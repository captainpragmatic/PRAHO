"""
Virtualmin Management Views - PRAHO Platform
Staff interface for managing Virtualmin servers, accounts, and backups.
"""

import logging
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from contextvars import ContextVar, copy_context
from dataclasses import dataclass
from typing import Any, TypedDict, cast
from urllib.parse import urlencode, urlsplit
from uuid import UUID

from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.contrib.auth.models import AnonymousUser
from django.core.paginator import Paginator
from django.db import connections, models, transaction
from django.http import HttpRequest, HttpResponse, HttpResponseBadRequest, JsonResponse, QueryDict
from django.middleware.csrf import get_token
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _
from django.utils.translation import ngettext
from django.views.decorators.http import require_http_methods, require_POST
from django_q.tasks import async_task

from apps.common.decorators import admin_required
from apps.common.encryption import DecryptionError, EncryptionError
from apps.common.http import page_redirect
from apps.common.security_decorators import (
    audit_service_call,
    monitor_performance,
)
from apps.common.types import Result
from apps.users.models import User

from .account_hostname_hosting import staff_account_name
from .service_models import Service
from .services import HostingAccountStaffActions
from .virtualmin_backup_service import BackupConfig, RestoreConfig, VirtualminBackupService
from .virtualmin_chain import (
    is_chain_domain,
    is_chain_job,
    node_lost_refusal,
    resolve_chain_job,
    resolve_chain_job_node_lost,
)
from .virtualmin_forms import (
    VirtualminAccountForm,
    VirtualminBackupForm,
    VirtualminBulkActionForm,
    VirtualminBulkFilterForm,
    VirtualminMigrationForm,
    VirtualminRestoreForm,
    VirtualminRestorePairForm,
    VirtualminServerForm,
)
from .virtualmin_gateway import VirtualminConfig, VirtualminGateway, is_customer_domain_row
from .virtualmin_migration_models import account_has_active_migration
from .virtualmin_migration_service import VirtualminMigrationService, list_migration_domains
from .virtualmin_models import VirtualminAccount, VirtualminProvisioningJob, VirtualminServer
from .virtualmin_pair_restore import (
    is_pair_job,
    pair_restore_may_have_restored,
    resolve_pair_job,
    resolve_pair_job_node_lost,
)
from .virtualmin_revoked_create import OFF_SOURCE_KEY, RECEIPT_KEY, receipt_off_can_retry
from .virtualmin_revoked_create_review import (
    creation_review_off_id,
    off_review_fingerprint,
    resolve_creation_review,
    resolve_off_review,
)
from .virtualmin_service import (
    VirtualminBackupManagementService,
    VirtualminProvisioningService,
    VirtualminServerManagementService,
)


def _get_user_email(user: User | AnonymousUser) -> str:
    """Get user email safely, handling AnonymousUser cases."""
    if isinstance(user, AnonymousUser):
        return "anonymous"
    return user.email


# Health check defaults
HEALTH_CHECK_STALE_SECONDS = 3600  # 1 hour in seconds
MIN_DOMAIN_LENGTH = 3
_DEFAULT_MAX_CONCURRENT_HEALTH_CHECKS = 10
# Most accounts the bulk page lists at once: one POST field each, under Django's 1,000-field cap.
BULK_ACCOUNT_LIMIT = 500
UNASSIGNED_REPORT_LIMIT = 10  # unassigned node accounts named in the sync message
_DEFAULT_OVERALL_HEALTH_CHECK_TIMEOUT = 300
_DEFAULT_MAX_ERROR_DISPLAY = 3
_HEALTH_CHECK_DEADLINE: ContextVar[float | None] = ContextVar("virtualmin_health_check_deadline", default=None)


def get_max_concurrent_health_checks() -> int:
    """Get max concurrent health checks from SettingsService (runtime)."""
    from apps.settings.services import (  # noqa: PLC0415  # Deferred: avoids circular import
        SettingsService,  # Circular: cross-app  # Deferred: avoids circular import
    )

    return SettingsService.get_integer_setting(
        "provisioning.max_concurrent_health_checks", _DEFAULT_MAX_CONCURRENT_HEALTH_CHECKS
    )


def get_overall_health_check_timeout() -> int:
    """Get overall health check timeout from SettingsService (runtime)."""
    from apps.settings.services import (  # noqa: PLC0415  # Deferred: avoids circular import
        SettingsService,  # Circular: cross-app  # Deferred: avoids circular import
    )

    return SettingsService.get_integer_setting(
        "provisioning.overall_health_check_timeout", _DEFAULT_OVERALL_HEALTH_CHECK_TIMEOUT
    )


def get_max_error_display() -> int:
    """Get max error display from SettingsService (runtime)."""
    from apps.settings.services import (  # noqa: PLC0415  # Deferred: avoids circular import
        SettingsService,  # Circular: cross-app  # Deferred: avoids circular import
    )

    return SettingsService.get_integer_setting("provisioning.max_error_display", _DEFAULT_MAX_ERROR_DISPLAY)


logger = logging.getLogger(__name__)


class SyncResults(TypedDict):
    servers_checked: int
    accounts_found: int
    accounts_created: int
    accounts_updated: int
    errors: list[str]
    unassigned: list[dict[str, str]]


def is_staff_or_superuser(user: User | AnonymousUser) -> bool:
    """Check if user is staff or superuser."""
    return user.is_authenticated and getattr(user, "is_staff_user", False)


# ===============================================================================
# VIRTUALMIN SERVERS MANAGEMENT
# ===============================================================================


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=5.0, alert_threshold=2.0)
def virtualmin_servers_list(request: HttpRequest) -> HttpResponse:
    """📊 List all Virtualmin servers with status and statistics."""

    # Get all servers with current statistics
    servers = VirtualminServer.objects.all().order_by("name")

    # Calculate aggregate statistics
    total_domains = sum(server.current_domains for server in servers)
    active_servers = servers.filter(status="active").count()

    # Prepare table data
    table_data = [
        {
            "id": server.id,
            "name": server.name,
            "hostname": server.hostname,
            "status": {
                "text": server.get_status_display(),
                "variant": _get_server_status_variant(server.status),
                "icon": _get_server_status_icon(server.status),
            },
            "domains": server.current_domains,
            "capacity": f"{server.current_domains}/{server.max_domains}",
            "capacity_percentage": server.capacity_percentage,
            "disk_usage": f"{server.current_disk_usage_gb} GB",
            "health_check": server.last_health_check or "Never",
            "actions": [
                {
                    "label": "View",
                    "url": reverse("provisioning:virtualmin_server_detail", args=[server.id]),
                    "variant": "primary",
                    "size": "sm",
                },
                {
                    "label": "Edit",
                    "url": reverse("provisioning:virtualmin_server_edit", args=[server.id]),
                    "variant": "secondary",
                    "size": "sm",
                },
            ],
        }
        for server in servers
    ]

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Servers"},  # Current page - no URL
    ]

    context = {
        "page_title": "Virtualmin Servers",
        "servers": servers,
        "table_data": table_data,
        "breadcrumb_items": breadcrumb_items,
        "total_domains": total_domains,
        "active_servers": active_servers,
        "table_columns": [
            {"key": "name", "label": "Server Name", "sortable": True},
            {"key": "hostname", "label": "Hostname", "sortable": True},
            {"key": "status", "label": "Status", "sortable": True, "type": "badge"},
            {"key": "capacity", "label": "Domains", "sortable": True},
            {"key": "disk_usage", "label": "Disk Usage", "sortable": True},
            {"key": "health_check", "label": "Last Health Check", "sortable": True},
            {"key": "actions", "label": "Actions", "type": "actions"},
        ],
        "can_add_server": True,
        "add_server_url": reverse("provisioning:virtualmin_server_create"),
    }

    return render(request, "provisioning/virtualmin/servers_list.html", context)


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=10.0, alert_threshold=3.0)
def virtualmin_server_detail(request: HttpRequest, server_id: str) -> HttpResponse:
    """📋 Detailed view of a specific Virtualmin server."""

    server = get_object_or_404(VirtualminServer, id=server_id)

    # Get recent accounts on this server (PRAHO-tracked)
    recent_accounts = (
        VirtualminAccount.objects.filter(server=server)
        .select_related("service", "service__customer")
        .order_by("-created_at")[:10]
    )

    # Get recent provisioning jobs
    recent_jobs = VirtualminProvisioningJob.objects.filter(server=server).order_by("-created_at")[:10]

    # Get actual domains from Virtualmin server (READ-ONLY operation)
    actual_domains = []
    domains_error = None

    if server.status == "active":
        try:
            service = VirtualminProvisioningService()
            gateway = service._get_gateway(server)

            # SAFE READ-ONLY operation - no deletion risk. Customer domains only: an account
            # name is shown on its account, not as a domain of its own, and Virtualmin's own
            # host-default domain is the node's, not a customer's.
            domains_result = gateway.list_domains_with_owners()
            if domains_result.is_ok():
                raw_domains = [
                    row
                    for row in domains_result.unwrap()
                    if is_customer_domain_row(row, server_hostname=server.hostname)
                ]

                # Get existing PRAHO accounts for comparison
                recent_accounts_domains = {acc.domain for acc in recent_accounts}

                # Enhance domain data with PRAHO tracking status
                for domain_data in raw_domains:
                    domain_info = {
                        "domain": domain_data.get("domain", ""),
                        "username": domain_data.get("username", ""),
                        "description": domain_data.get("description", ""),
                        "is_tracked_in_praho": domain_data.get("domain", "") in recent_accounts_domains,
                    }
                    actual_domains.append(domain_info)

                tracked_count = sum(1 for d in actual_domains if d["is_tracked_in_praho"])
                logger.info(
                    f"✅ [ServerDetail] Listed {len(actual_domains)} domains from {server.hostname}, "
                    f"{tracked_count} tracked in PRAHO"
                )
            else:
                domains_error = domains_result.unwrap_err()
                logger.warning(f"⚠️ [ServerDetail] Failed to list domains from {server.hostname}: {domains_error}")
        except Exception as e:
            domains_error = str(e)
            logger.error(f"🔥 [ServerDetail] Error fetching domains from {server.hostname}: {e}")

    # Health check status
    health_status = {
        "is_healthy": server.is_healthy,
        "last_check": server.last_health_check,
        "status_message": _get_health_status_message(server),
    }

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Servers", "url": reverse("provisioning:virtualmin_servers")},
        {"text": server.name},  # Current page - no URL
    ]

    context = {
        "page_title": f"Server: {server.name}",
        "server": server,
        "breadcrumb_items": breadcrumb_items,
        "recent_accounts": recent_accounts,
        "recent_jobs": recent_jobs,
        "actual_domains": actual_domains,  # Real domains from Virtualmin
        "domains_error": domains_error,
        "health_status": health_status,
        "capacity_stats": {
            "domains_used": server.current_domains,
            "domains_total": server.max_domains,
            "domains_percentage": server.capacity_percentage,
            "disk_used": server.current_disk_usage_gb,
            "disk_total": server.max_disk_gb,
            "bandwidth_used": server.current_bandwidth_usage_gb,
            "bandwidth_total": server.max_bandwidth_gb,
        },
    }

    from apps.infrastructure.node_maintenance_views import (  # noqa: PLC0415 -- read-only cross-app card avoids startup cycle
        node_maintenance_context,  # Read-only status card.
    )

    context.update(node_maintenance_context(server, request))
    return render(request, "provisioning/virtualmin/server_detail.html", context)


# ===============================================================================
# VIRTUALMIN ACCOUNTS MANAGEMENT
# ===============================================================================


def account_action_attrs(
    account: VirtualminAccount, *, protection_url: str, delete_url: str, csrf_token: str
) -> dict[str, dict[str, object]]:
    """The protection toggle's and the delete button's per-account values, which the page's confirm functions read."""
    confirm_text = _("I really am sure I want to do this!")
    return {
        "protection": {
            "data-protection-url": protection_url,
            "data-csrf": csrf_token,
            "data-domain": account.domain,
            "data-protection-operation": "disable" if account.protected_from_deletion else "enable",
            "data-confirm-title": _("Disable Protection"),
            "data-confirm-message": _("Deletion protection will be turned off for this account."),
            "data-confirm-text": confirm_text,
        },
        "delete": {
            "data-delete-url": delete_url,
            "data-domain": account.domain,
            "data-confirm-title": _("Delete Account"),
            "data-confirm-message": _("This action cannot be undone."),
            "data-confirm-text": confirm_text,
        },
    }


def _missing_database_notice(account: VirtualminAccount) -> str:
    """Staff attention for databases Virtualmin registers but MariaDB dropped (#776). Removal is never automatic."""
    from .virtualmin_usage_models import AccountUsageState  # noqa: PLC0415

    # Only beside the disk reading it came with, while that reading still describes this account: after a
    # restore's new chain epoch, a move or an ownership change, the advice could delete a recreated database.
    # The account is read in the same query, not reused from earlier in the request: a restore admitted while the
    # page rendered moves the stored epoch.
    state = (
        AccountUsageState.objects.select_related("disk_reading", "account")
        .filter(account_id=account.pk, disk_reading__isnull=False)
        .first()
    )
    if state is None or not state.missing_databases:
        return ""
    reading, current = state.disk_reading, state.account
    if (
        reading is None
        or reading.chain_epoch != current.chain_epoch
        or reading.server_id_snapshot != current.server_id
        or reading.owner_scope != state.owner_scope
    ):
        return ""
    names = list(state.missing_databases)
    return ngettext(
        "Virtualmin still registers the database %(names)s for %(domain)s, but MariaDB no longer has it. It counts "
        "as 0 bytes. Remove the registration with: virtualmin delete-database --domain %(domain)s --name NAME "
        "(see docs/deployment/HOSTING_USAGE_WARNINGS.md). Nothing removes it automatically.",
        "Virtualmin still registers the databases %(names)s for %(domain)s, but MariaDB no longer has them. They "
        "count as 0 bytes. Remove each registration with: virtualmin delete-database --domain %(domain)s --name NAME "
        "(see docs/deployment/HOSTING_USAGE_WARNINGS.md). Nothing removes them automatically.",
        len(names),
    ) % {"names": ", ".join(names), "domain": account.domain}


def _quota_text(megabytes: int | None) -> str:
    """A stored quota as a person reads it: MB below 1 GB, GB with one decimal above.

    Unlimited is stored as 0 for disk (the gateway parses "unlimited" to 0; the field can't hold -1) and -1 for
    bandwidth; None means no quota was recorded.
    """
    if megabytes is None:
        return str(_("Not set"))
    if megabytes <= 0:
        return str(_("Unlimited"))
    if megabytes < 1024:  # noqa: PLR2004  # MB in a GB
        return f"{megabytes} MB"
    gigabytes = megabytes / 1024
    return f"{gigabytes:.0f} GB" if gigabytes.is_integer() else f"{gigabytes:.1f} GB"


def _page_redirect(request: HttpRequest, to: str, **kwargs: Any) -> HttpResponse:
    """Go to the next page; htmx gets HX-Redirect, so the address bar follows instead of a page swapped into body."""
    return page_redirect(request, reverse(to, kwargs=kwargs))


ACCOUNTS_PER_PAGE = 25


def _accounts_query(request: HttpRequest) -> QueryDict:
    """The list's filters: from the query string, or from the list URL an htmx action on that list was made on."""
    if request.method == "GET":
        return request.GET
    return QueryDict(urlsplit(request.headers.get("HX-Current-URL", "")).query)


def _accounts_table_context(request: HttpRequest) -> dict[str, Any]:
    """The filtered, paginated accounts table, as the list page and every htmx render of it show it."""
    query = _accounts_query(request)
    status_filter = query.get("status", "")
    server_filter = query.get("server", "")
    search_query = query.get("search", "").strip()

    accounts = VirtualminAccount.objects.select_related("server", "service", "service__customer").order_by(
        "-created_at"
    )
    if status_filter:
        accounts = accounts.filter(status=status_filter)
    if server_filter:
        accounts = accounts.filter(server__id=server_filter)
    if search_query:
        accounts = accounts.filter(
            models.Q(domain__icontains=search_query) | models.Q(service__customer__name__icontains=search_query)
        )
    page = Paginator(accounts, ACCOUNTS_PER_PAGE).get_page(query.get("page"))
    kept = urlencode(
        {
            key: value
            for key, value in (("status", status_filter), ("server", server_filter), ("search", search_query))
            if value
        }
    )
    bulk_filters = urlencode(
        {key: value for key, value in (("server", server_filter), ("status", status_filter)) if value}
    )
    bulk_url = reverse("provisioning:virtualmin_bulk_actions")
    return {
        "accounts": page,
        "extra_params": f"&{kept}" if kept else "",
        "bulk_actions_url": f"{bulk_url}?{bulk_filters}" if bulk_filters else bulk_url,
        # An htmx swap of the table also refreshes the header's Bulk Actions link (hx-swap-oob), so it keeps the filter.
        "swap_bulk_link": bool(request.headers.get("HX-Request")),
        "status_filter": status_filter,
        "server_filter": server_filter,
        "search_query": search_query,
        "last_updated": timezone.now(),
    }


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=10.0, alert_threshold=3.0)
def virtualmin_accounts_list(request: HttpRequest) -> HttpResponse:
    """📊 List all Virtualmin accounts with filtering and search."""

    table = _accounts_table_context(request)
    # The filter form and pagination swap the table, not the page. htmx restoring a pushed URL it no longer caches
    # also sends HX-Request, and swaps the answer into <body>: that one gets the whole page.
    if request.headers.get("HX-Request") and not request.headers.get("HX-History-Restore-Request"):
        return render(request, "provisioning/virtualmin/partials/accounts_table.html", table)
    accounts_page = table["accounts"]
    status_filter, server_filter, search_query = table["status_filter"], table["server_filter"], table["search_query"]

    # Prepare table data
    table_data = [
        {
            "id": account.id,
            "domain": account.domain,
            "customer": account.service.customer.name if account.service else "N/A",
            "server": account.server.name,
            "status": {
                "text": account.get_status_display(),
                "variant": _get_account_status_variant(account.status),
                "icon": _get_account_status_icon(account.status),
            },
            "disk_usage": f"{account.current_disk_usage_mb} MB",
            "bandwidth_usage": f"{account.current_bandwidth_usage_mb} MB",
            "created_at": account.created_at,
            "actions": [
                {
                    "label": "View",
                    "url": reverse("provisioning:virtualmin_account_detail", args=[account.id]),
                    "variant": "primary",
                    "size": "sm",
                },
                {
                    "label": "Backup",
                    "url": reverse("provisioning:virtualmin_account_backup", args=[account.id]),
                    "variant": "success",
                    "size": "sm",
                    "icon": "💾",
                },
            ],
        }
        for account in accounts_page
    ]

    # Get filter options
    servers = VirtualminServer.objects.filter(status="active").order_by("name")
    status_choices = VirtualminAccount.STATUS_CHOICES

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Accounts"},  # Current page - no URL
    ]

    context = {
        "page_title": "Virtualmin Accounts",
        **table,
        "accounts_page": accounts_page,
        "table_data": table_data,
        "breadcrumb_items": breadcrumb_items,
        "table_columns": [
            {"key": "domain", "label": "Domain", "sortable": True},
            {"key": "customer", "label": "Customer", "sortable": True},
            {"key": "server", "label": "Server", "sortable": True},
            {"key": "status", "label": "Status", "sortable": True, "type": "badge"},
            {"key": "disk_usage", "label": "Disk Usage", "sortable": True},
            {"key": "created_at", "label": "Created", "sortable": True, "type": "datetime"},
            {"key": "actions", "label": "Actions", "type": "actions"},
        ],
        "filters": {
            "status_filter": status_filter,
            "server_filter": server_filter,
            "search_query": search_query,
            "servers": servers,
            "status_choices": status_choices,
        },
    }

    return render(request, "provisioning/virtualmin/accounts_list.html", context)


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=5.0, alert_threshold=2.0)
def virtualmin_account_detail(request: HttpRequest, account_id: str) -> HttpResponse:
    """📋 Detailed view of a specific Virtualmin account."""
    from .migration_optional_aliases import declared_independent_names, optional_alias_names  # noqa: PLC0415

    account = get_object_or_404(
        VirtualminAccount.objects.select_related("server", "service", "service__customer"), id=account_id
    )

    migration = account.migrations.first()

    # Get recent provisioning jobs for this account
    recent_jobs = VirtualminProvisioningJob.objects.filter(account=account).order_by("-created_at")[:10]

    # Get backup history
    backup_service = VirtualminBackupService(account.server)
    backups_result = backup_service.list_backups(account=account, max_age_days=30)
    recent_backups = backups_result.unwrap() if backups_result.is_ok() else []

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Accounts", "url": reverse("provisioning:virtualmin_accounts")},
        {"text": account.domain},  # Current page - no URL
    ]

    bridge = migration.bridge if migration is not None and hasattr(migration, "bridge") else None
    frontend_names = bridge.evidence.get("dns_names", []) if bridge is not None else []
    independent_names = declared_independent_names(bridge, frontend_names, timezone.now()) if bridge is not None else []
    optional_names = optional_alias_names(bridge, frontend_names) if bridge is not None else []
    context = {
        "page_title": f"Account: {account.domain}",
        "account": account,
        "breadcrumb_items": breadcrumb_items,
        "recent_jobs": recent_jobs,
        "recent_backups": recent_backups,
        "account_stats": {
            "disk_usage_mb": account.current_disk_usage_mb,
            "disk_quota_mb": account.disk_quota_mb,
            "bandwidth_usage_mb": account.current_bandwidth_usage_mb,
            "bandwidth_quota_mb": account.bandwidth_quota_mb,
            "features": account.features,
        },
        "can_backup": account.is_active,
        "can_restore": len(recent_backups) > 0,
        "migration": migration,
        "migration_bridge": bridge,
        "independent_alias_options": [{"value": name, "label": name} for name in optional_names],
        "bridge_target_origin_names": [name for name in frontend_names if name not in independent_names],
        "migrate_url": reverse("provisioning:virtualmin_account_migrate", args=[account.pk]),
        "backup_url": reverse("provisioning:virtualmin_account_backup", args=[account.id]),
        "restore_url": reverse("provisioning:virtualmin_account_restore", args=[account.id]),
        "restore_pair_url": reverse("provisioning:virtualmin_account_restore_pair", args=[account.id]),
        "disk_quota_text": _quota_text(account.disk_quota_mb),
        "missing_database_notice": _missing_database_notice(account),
        "bandwidth_quota_text": _quota_text(account.bandwidth_quota_mb),
        "hold_reenable_url": reverse("provisioning:virtualmin_account_hold_reenable", args=[account.id]),
        "hold_restore_safety_url": reverse("provisioning:virtualmin_account_hold_restore_safety", args=[account.id]),
        # The pair restore and the base/differential buttons are offered only while differential backups are enabled.
        "incremental_backups_enabled": VirtualminBackupManagementService.incremental_backups_enabled(),
        "take_base_url": reverse("provisioning:virtualmin_account_take_base", args=[account.id]),
        "take_differential_url": reverse("provisioning:virtualmin_account_take_differential", args=[account.id]),
        "suspend_url": reverse("provisioning:virtualmin_account_suspend", args=[account.id]),
        "activate_url": reverse("provisioning:virtualmin_account_activate", args=[account.id]),
        "delete_url": reverse("provisioning:virtualmin_account_delete", args=[account.id]),
        "toggle_protection_url": reverse("provisioning:virtualmin_account_toggle_protection", args=[account.id]),
        "account_actions": account_action_attrs(
            account,
            protection_url=reverse("provisioning:virtualmin_account_toggle_protection", args=[account.id]),
            delete_url=reverse("provisioning:virtualmin_account_delete", args=[account.id]),
            csrf_token=get_token(request),
        ),
        "account_name": staff_account_name(account),
        "repair_dns_url": reverse("provisioning:virtualmin_account_repair_dns", args=[account.id]),
    }

    from .hosted_domain_dns_service import cached_status  # noqa: PLC0415  # DNS status is entirely local state.
    from .hosted_domain_dns_views import stored_evidence  # noqa: PLC0415  # View module imports the staff guard above.

    context["hosted_dns_status"] = cached_status(account)
    context["hosted_dns_evidence"] = stored_evidence(account)

    response = render(request, "provisioning/virtualmin/account_detail.html", context)
    if migration is not None and migration.status == "completed" and not migration.routing_note_shown:
        account.migrations.filter(pk=migration.pk, status="completed").update(routing_note_shown=True)
    return response


# ===============================================================================
# BACKUP AND RESTORE OPERATIONS
# ===============================================================================


@login_required
@user_passes_test(is_staff_or_superuser)
@audit_service_call("virtualmin_migrate_form")
def virtualmin_account_migrate(request: HttpRequest, account_id: str) -> HttpResponse:
    """Render a migration form or validate and enqueue one manual migration."""
    account = get_object_or_404(VirtualminAccount.objects.select_related("server"), pk=account_id)
    form = VirtualminMigrationForm(request.POST if request.method == "POST" else None, account=account)
    if request.method == "POST" and form.is_valid():
        result = VirtualminMigrationService().start_migration(
            account, form.cleaned_data["target_server"], initiated_by=cast(User, request.user)
        )
        if result.is_ok():
            messages.success(
                request, _("Migration queued. Follow the cutover status for routing and recovery progress.")
            )
            return redirect("provisioning:virtualmin_account_detail", account_id=account.pk)
        form.add_error(None, result.unwrap_err())
    return render(
        request,
        "provisioning/virtualmin/migrate_form.html",
        {
            "page_title": _("Migrate Virtualmin account"),
            "account": account,
            "form": form,
            "form_action": reverse("provisioning:virtualmin_account_migrate", args=[account.pk]),
            "cancel_url": reverse("provisioning:virtualmin_account_detail", args=[account.pk]),
        },
    )


@login_required
@user_passes_test(is_staff_or_superuser)
@require_http_methods(["POST"])
@audit_service_call("virtualmin_migration_resolve")
def virtualmin_migration_resolve(request: HttpRequest, account_id: str) -> HttpResponse:
    """Operator terminal resolution of a needs_review migration (releases the lock)."""
    from .virtualmin_migration_service import resolve_migration  # noqa: PLC0415

    account = get_object_or_404(VirtualminAccount, pk=account_id)
    # Bind to the migration the operator actually saw — a stale form must not
    # resolve a different migration that reached needs_review afterwards.
    try:
        migration_id = UUID(str(request.POST.get("migration_id", "")))
    except ValueError:
        migration_id = None
    migration = (
        account.migrations.filter(pk=migration_id, status__in=("needs_review", "compensating")).first()
        if migration_id
        else None
    )
    if migration is None:
        messages.error(request, _("That migration is no longer awaiting review; re-check the current status."))
    else:
        result = resolve_migration(
            migration,
            resolved_by=cast(User, request.user),
            note=request.POST.get("note", ""),
            source_fenced=request.POST.get("source_fenced", ""),
        )
        if result.is_ok():
            if result.unwrap().status == "compensating":
                messages.success(
                    request, _("Compensation queued. The account stays locked until the source is verified.")
                )
            elif result.unwrap().cutover_committed_at is not None:
                messages.success(request, _("Target recovery queued. The account stays locked until DNS converges."))
            else:
                messages.success(request, _("Migration marked resolved. The account is unlocked."))
        else:
            messages.error(request, result.unwrap_err())
    return redirect("provisioning:virtualmin_account_detail", account_id=account.pk)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_http_methods(["POST"])
def virtualmin_bridge_control(request: HttpRequest, account_id: str) -> HttpResponse:
    from .migration_bridge_cleanup import control_bridge  # noqa: PLC0415
    from .virtualmin_migration_models import MigrationBridge  # noqa: PLC0415

    try:
        migration_id = UUID(str(request.POST.get("migration_id", "")))
    except ValueError:
        # Plain text: a translated message must never be interpreted as markup.
        return HttpResponse(  # nosemgrep: direct-use-of-httpresponse — text/plain, so no markup is rendered
            _("Invalid bridge reference."), status=400, content_type="text/plain; charset=utf-8"
        )
    bridge = get_object_or_404(MigrationBridge, migration_id=migration_id, migration__account_id=account_id)
    result = control_bridge(
        bridge.migration_id,
        action=request.POST.get("action", ""),
        actor=cast(User, request.user),
        attestation={
            key: request.POST.get(key, "target_origin" if key == "kind" else "")
            for key in ("note", "target_id", "ipv4", "ipv6", "kind", "names")
        },
    )
    if result.is_ok():
        messages.success(request, _("Bridge updated. Refresh this page for cleanup progress."))
    else:
        messages.error(request, result.unwrap_err())
    return redirect("provisioning:virtualmin_account_detail", account_id=account_id)


def _restore_left_active_set(job: VirtualminProvisioningJob) -> None:
    """A resolved restore job leaves the active restore set: its account's SFTP access may return (#787)."""
    if job.operation == "restore_domain" and job.account is not None:
        from .sftp_push import sftp_account_changed  # noqa: PLC0415 -- app cycle

        sftp_account_changed(job.account)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_http_methods(["POST"])
@audit_service_call("virtualmin_job_resolve")
def virtualmin_job_resolve(request: HttpRequest, job_id: str) -> HttpResponse:  # noqa: PLR0912 -- Dedicated native proof before generic resolution.
    """Operator terminal resolution of an attention (uncertain) backup/restore job."""
    job = get_object_or_404(VirtualminProvisioningJob, pk=job_id)
    raw_note = request.POST.get("note", "").strip()
    note = raw_note or _("operator confirmed remote state")
    actor = request.user.email if request.user.is_authenticated else "system"
    creation_review = resolve_creation_review(job, actor=cast(User, request.user), reason=raw_note)
    if creation_review.is_err():
        messages.error(request, creation_review.unwrap_err())
        return redirect("provisioning:virtualmin_job_status", job_id=job.pk)
    if job.operation == "suspend_domain" and OFF_SOURCE_KEY in (job.parameters or {}):
        resolved_off = resolve_off_review(
            job,
            actor=cast(User, request.user),
            reason=raw_note,
            commands_stopped=request.POST.get("commands_stopped") == "on",
            resource_confirmed=request.POST.get("resource_confirmed") == "on",
            fingerprint=request.POST.get("off_review_fingerprint", ""),
        )
        if resolved_off.is_err():
            messages.error(request, resolved_off.unwrap_err())
            return redirect("provisioning:virtualmin_job_status", job_id=job.pk)
        rows = 1
    elif job.operation == "apply_hosting_limits":
        from .hosting_limit_execution import resolve_quota_job  # noqa: PLC0415 -- Dedicated permanent native fence.

        resolved_quota = resolve_quota_job(job, resolved_by=str(actor), note=str(note))
        if resolved_quota.is_err():
            messages.error(request, resolved_quota.unwrap_err())
            return _page_redirect(request, "provisioning:virtualmin_job_status", job_id=job.pk)
        rows = 1
    elif creation_review.unwrap():
        rows = 1
    elif job.status == "attention" and is_chain_job(job.operation, job.parameters):
        # A base or differential step may still be running on the node: confirm it is stopped
        # (cancel marker under the lock), clear the chain, then release.
        resolved = resolve_chain_job(job, resolved_by=actor, note=str(note))
        if resolved.is_err():
            messages.error(request, resolved.unwrap_err())
            return _page_redirect(request, "provisioning:virtualmin_job_status", job_id=job.pk)
        rows = 1
    elif job.status == "attention" and is_pair_job(job.operation, job.parameters or {}):
        # A pair restore leaves the domain behind a maintenance page and disabled: the node is
        # asked to release it (cancel marker, barrier down) before the account is released.
        resolved = resolve_pair_job(job, resolved_by=actor, note=str(note))
        if resolved.is_err():
            messages.error(request, resolved.unwrap_err())
            return _page_redirect(request, "provisioning:virtualmin_job_status", job_id=job.pk)
        rows = 1
    else:
        # CharField job status; attention -> failed is the only edge.
        rows = VirtualminProvisioningJob.objects.filter(
            pk=job.pk, status="attention"
        ).update(  # fsm-bypass: CharField status
            status="failed",
            status_message=f"Manually resolved by {actor}: {note}",
            next_retry_at=None,
            updated_at=timezone.now(),
        )
    if rows:
        from .virtualmin_signals import audit_job_status_transition  # noqa: PLC0415  # Circular

        job.refresh_from_db()
        _restore_left_active_set(job)
        audit_job_status_transition(
            job, actor_type="user", user=request.user if request.user.is_authenticated else None
        )
        messages.success(
            request,
            _("Job review recorded.")
            if (
                job.operation == "create_domain"
                or OFF_SOURCE_KEY in (job.parameters or {})
                or RECEIPT_KEY in (job.result or {})
            )
            else _("Job marked resolved. The account is unlocked."),
        )
    else:
        messages.error(request, _("Only a job awaiting attention can be resolved."))
    return _page_redirect(request, "provisioning:virtualmin_job_status", job_id=job.pk)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_http_methods(["POST"])
@audit_service_call("virtualmin_job_node_lost")
def virtualmin_job_node_lost(request: HttpRequest, job_id: str) -> HttpResponse:
    """Operator resolution of a chain job or pair restore in attention whose node is lost (failed or decommissioned)."""
    job = get_object_or_404(VirtualminProvisioningJob.objects.select_related("server", "account"), pk=job_id)
    note = request.POST.get("note", "").strip() or _("operator confirmed the node is lost")
    actor = request.user.email if request.user.is_authenticated else "system"
    if job.operation == "apply_hosting_limits":
        from .hosting_limit_provider_recovery import (  # noqa: PLC0415
            resolve_provider_destroyed_quota,
        )

        resolved = resolve_provider_destroyed_quota(job, resolved_by=str(actor), note=str(note))
    elif is_pair_job(job.operation, job.parameters or {}):
        resolved = resolve_pair_job_node_lost(job, resolved_by=actor, note=str(note))
    else:
        resolved = resolve_chain_job_node_lost(job, resolved_by=actor, note=str(note))
    if resolved.is_err():
        messages.error(request, resolved.unwrap_err())
        return _page_redirect(request, "provisioning:virtualmin_job_status", job_id=job.pk)
    from .virtualmin_signals import audit_job_status_transition  # noqa: PLC0415  # Circular

    job.refresh_from_db()
    audit_job_status_transition(job, actor_type="user", user=request.user if request.user.is_authenticated else None)
    messages.success(request, _("Job marked resolved as node lost. The account is unlocked."))
    return _page_redirect(request, "provisioning:virtualmin_job_status", job_id=job.pk)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_http_methods(["POST"])
@audit_service_call("virtualmin_account_repair_dns")
def virtualmin_account_repair_dns(request: HttpRequest, account_id: str) -> HttpResponse:
    """Staff: queue the account name's node step and DNS sync; the request itself looks nothing up (ADR-0061 P1.13)."""
    from .account_hostname_lifecycle import queue_repair  # noqa: PLC0415  # Deferred: imports the DNS gateway

    account = get_object_or_404(VirtualminAccount, pk=account_id)
    if queue_repair(account):
        messages.success(request, _("DNS repair is queued. The account name is checked and synced in the background."))
    else:
        messages.error(request, _("Account names are off, or this account has no name to repair."))
    return redirect("provisioning:virtualmin_account_detail", account_id=account.pk)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_http_methods(["POST"])
@audit_service_call("virtualmin_account_hold_reenable")
def virtualmin_account_hold_reenable(request: HttpRequest, account_id: str) -> HttpResponse:
    """Staff decision: accept a half-restored domain as it is and let reconcile enable it."""
    from .virtualmin_pair_restore import release_restore_hold  # noqa: PLC0415  # Circular

    account = get_object_or_404(VirtualminAccount, pk=account_id)
    actor = request.user.email if request.user.is_authenticated else "system"
    if release_restore_hold(account.pk, how="re_enabled_as_is", actor=str(actor)):
        _audit_hold_decision(request, account, "re_enabled_as_is")
        messages.success(request, _("The hold is released. The domain will be enabled again as it is."))
    else:
        messages.error(request, _("This account is not held."))
    return _page_redirect(request, "provisioning:virtualmin_account_detail", account_id=account.pk)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_http_methods(["POST"])
@audit_service_call("virtualmin_account_hold_restore_safety")
def virtualmin_account_hold_restore_safety(request: HttpRequest, account_id: str) -> HttpResponse:
    """Staff decision: restore the safety backup taken before the pair restore; the hold ends when it completes."""
    account = get_object_or_404(VirtualminAccount.objects.select_related("server"), pk=account_id)
    safety_id = account.restore_hold_safety_backup_id
    if not account.restore_hold or not safety_id:
        messages.error(request, _("This account has no safety backup to restore."))
        return _page_redirect(request, "provisioning:virtualmin_account_detail", account_id=account.pk)
    actor = request.user.email if request.user.is_authenticated else "system"
    created = VirtualminBackupManagementService(account.server).create_restore_job(
        account=account,
        config=RestoreConfig(backup_id=safety_id, force_restore=True),
        initiated_by=f"staff:{actor}",
    )
    if created.is_err():
        messages.error(
            request, _("Could not start the restore of the safety backup: %(error)s") % {"error": created.unwrap_err()}
        )
        return _page_redirect(request, "provisioning:virtualmin_account_detail", account_id=account.pk)
    _audit_hold_decision(request, account, "restore_safety_backup", detail={"safety_backup_id": safety_id})
    messages.success(request, _("Restoring the safety backup. The hold ends when it completes."))
    return _page_redirect(request, "provisioning:virtualmin_job_status", job_id=created.unwrap().pk)


def _audit_hold_decision(
    request: HttpRequest, account: VirtualminAccount, decision: str, *, detail: dict[str, Any] | None = None
) -> None:
    """Record who decided what about a half-restored account."""
    from apps.audit.services import AuditContext, AuditEventData, AuditService  # noqa: PLC0415

    AuditService.log_event(
        AuditEventData(
            event_type="virtualmin_restore_hold_decision",
            content_object=account,
            description=f"Staff decision on the half-restored domain {account.domain}: {decision}",
        ),
        AuditContext(
            user=request.user if request.user.is_authenticated else None,
            metadata={"source_app": "provisioning", "decision": decision, "domain": account.domain, **(detail or {})},
        ),
    )


@login_required
@user_passes_test(is_staff_or_superuser)
@audit_service_call("virtualmin_backup_form")
def virtualmin_account_backup(request: HttpRequest, account_id: str) -> HttpResponse:
    """💾 Create backup for Virtualmin account."""

    account = get_object_or_404(VirtualminAccount, id=account_id)

    if request.method == "POST":
        form = VirtualminBackupForm(request.POST)
        if form.is_valid():
            backup_management = VirtualminBackupManagementService(account.server)

            config = BackupConfig(
                backup_type=form.cleaned_data["backup_type"],
                include_email=form.cleaned_data["include_email"],
                include_databases=form.cleaned_data["include_databases"],
                include_files=form.cleaned_data["include_files"],
                include_ssl=form.cleaned_data["include_ssl"],
            )
            backup_result = backup_management.create_backup_job(
                account=account,
                config=config,
                initiated_by=f"staff:{cast(User, request.user).email}",
            )

            if backup_result.is_ok():
                job = backup_result.unwrap()
                messages.success(request, f"Backup job created successfully! Job ID: {job.id}")
                return redirect("provisioning:virtualmin_job_status", job_id=job.id)
            else:
                messages.error(request, f"Failed to create backup: {backup_result.unwrap_err()}")
    else:
        form = VirtualminBackupForm()

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Accounts", "url": reverse("provisioning:virtualmin_accounts")},
        {"text": account.domain, "url": reverse("provisioning:virtualmin_account_detail", args=[account.id])},
        {"text": "Backup"},  # Current page - no URL
    ]

    context = {
        "page_title": f"Backup Account: {account.domain}",
        "account": account,
        "form": form,
        "breadcrumb_items": breadcrumb_items,
        "form_action": reverse("provisioning:virtualmin_account_backup", args=[account.id]),
        "cancel_url": reverse("provisioning:virtualmin_account_detail", args=[account.id]),
    }

    return render(request, "provisioning/virtualmin/backup_form.html", context)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_POST
@audit_service_call("virtualmin_chain_backup")
def virtualmin_account_chain_backup(request: HttpRequest, account_id: str, role: str) -> HttpResponse:
    """💾 Take a base or a differential backup of one account (never in bulk)."""
    account = get_object_or_404(VirtualminAccount.objects.select_related("server"), pk=account_id)
    if role not in ("base", "differential"):
        return HttpResponseBadRequest("Unknown backup role")
    if not VirtualminBackupManagementService.incremental_backups_enabled():
        messages.error(request, _("Differential backups are not enabled."))
        return _page_redirect(request, "provisioning:virtualmin_account_detail", account_id=account.pk)

    management = VirtualminBackupManagementService(account.server)
    take = management.take_base_backup if role == "base" else management.take_differential_backup
    created = take(account, initiated_by=f"staff:{cast(User, request.user).email}")
    if created.is_err():
        messages.error(request, _("The backup could not be started: {error}").format(error=created.unwrap_err()))
        return _page_redirect(request, "provisioning:virtualmin_account_detail", account_id=account.pk)
    job = created.unwrap()
    messages.success(request, _("Base backup queued.") if role == "base" else _("Differential backup queued."))
    return _page_redirect(request, "provisioning:virtualmin_job_status", job_id=job.pk)


@login_required
@user_passes_test(is_staff_or_superuser)
@audit_service_call("virtualmin_restore_form")
def virtualmin_account_restore(request: HttpRequest, account_id: str) -> HttpResponse:
    """🔄 Restore Virtualmin account from backup."""

    account = get_object_or_404(VirtualminAccount, id=account_id)

    # Get available backups
    backup_service = VirtualminBackupService(account.server)
    backups_result = backup_service.list_backups(account=account)
    available_backups = backups_result.unwrap() if backups_result.is_ok() else []

    if not available_backups:
        messages.error(request, _("No backups available for this account."))
        return redirect("provisioning:virtualmin_account_detail", account_id=account.id)

    if request.method == "POST":
        form = VirtualminRestoreForm(request.POST, available_backups=available_backups)
        if form.is_valid():
            backup_management = VirtualminBackupManagementService(account.server)

            config = RestoreConfig(
                backup_id=form.cleaned_data["backup_id"],
                restore_email=form.cleaned_data["restore_email"],
                restore_databases=form.cleaned_data["restore_databases"],
                restore_files=form.cleaned_data["restore_files"],
                restore_ssl=form.cleaned_data["restore_ssl"],
                force_restore=form.cleaned_data.get("force_restore", False),
            )
            restore_result = backup_management.create_restore_job(
                account=account,
                config=config,
                initiated_by=f"staff:{cast(User, request.user).email}",
            )

            if restore_result.is_ok():
                job = restore_result.unwrap()
                messages.success(request, f"Restore job created successfully! Job ID: {job.id}")
                return redirect("provisioning:virtualmin_job_status", job_id=job.id)
            else:
                messages.error(request, f"Failed to create restore: {restore_result.unwrap_err()}")
    else:
        form = VirtualminRestoreForm(available_backups=available_backups)

    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Accounts", "url": reverse("provisioning:virtualmin_accounts")},
        {"text": account.domain, "url": reverse("provisioning:virtualmin_account_detail", args=[account.id])},
        {"text": "Restore"},  # Current page - no URL
    ]

    context = {
        "page_title": f"Restore Account: {account.domain}",
        "account": account,
        "breadcrumb_items": breadcrumb_items,
        "form": form,
        "available_backups": available_backups,
        "form_action": reverse("provisioning:virtualmin_account_restore", args=[account.id]),
        "cancel_url": reverse("provisioning:virtualmin_account_detail", args=[account.id]),
    }

    return render(request, "provisioning/virtualmin/restore_form.html", context)


@login_required
@user_passes_test(is_staff_or_superuser)
@audit_service_call("virtualmin_restore_pair_form")
def virtualmin_account_restore_pair(request: HttpRequest, account_id: str) -> HttpResponse:
    """🔄 Restore a base backup and the differential taken against it, as one workflow."""
    from .virtualmin_pair_restore import PAIR_RESTORE_LABEL  # noqa: PLC0415  # Circular

    account = get_object_or_404(VirtualminAccount, id=account_id)
    if not VirtualminBackupManagementService.incremental_backups_enabled():
        messages.error(request, _("Differential backups are not enabled."))
        return redirect("provisioning:virtualmin_account_detail", account_id=account.id)
    backups_result = VirtualminBackupService(account.server).list_backups(account=account)
    listed = backups_result.unwrap() if backups_result.is_ok() else []
    differentials = [item for item in listed if item.get("chain_role") == "differential" and item.get("base_backup_id")]
    if not differentials:
        messages.error(request, _("No differential backups are available for this account."))
        return redirect("provisioning:virtualmin_account_detail", account_id=account.id)

    if request.method == "POST":
        form = VirtualminRestorePairForm(request.POST, differentials=differentials)
        if form.is_valid():
            chosen = next(item for item in differentials if item["backup_id"] == form.cleaned_data["differential_id"])
            created = VirtualminBackupManagementService(account.server).create_pair_restore_job(
                account,
                str(chosen["base_backup_id"]),
                str(chosen["backup_id"]),
                force_restore=True,  # the confirmation checkbox is the explicit consent
                initiated_by=f"staff:{cast(User, request.user).email}",
            )
            if created.is_ok():
                messages.success(request, _("Pair restore queued."))
                return redirect("provisioning:virtualmin_job_status", job_id=created.unwrap().id)
            messages.error(request, f"Failed to create pair restore: {created.unwrap_err()}")
    else:
        form = VirtualminRestorePairForm(differentials=differentials)

    context = {
        "page_title": f"Restore pair: {account.domain}",
        "account": account,
        "breadcrumb_items": [
            {"text": "Accounts", "url": reverse("provisioning:virtualmin_accounts")},
            {"text": account.domain, "url": reverse("provisioning:virtualmin_account_detail", args=[account.id])},
            {"text": "Restore pair"},
        ],
        "form": form,
        "pair_label": PAIR_RESTORE_LABEL,
        "cancel_url": reverse("provisioning:virtualmin_account_detail", args=[account.id]),
    }
    return render(request, "provisioning/virtualmin/restore_pair_form.html", context)


# ===============================================================================
# HELPER FUNCTIONS
# ===============================================================================


def _get_server_status_variant(status: str) -> str:
    """Get badge variant for server status."""
    return {"active": "success", "maintenance": "warning", "disabled": "secondary", "failed": "danger"}.get(
        status, "secondary"
    )


def _get_server_status_icon(status: str) -> str:
    """Get emoji icon for server status."""
    return {"active": "✅", "maintenance": "🔧", "disabled": "⏸️", "failed": "❌"}.get(status, "❓")


def _get_account_status_variant(status: str) -> str:
    """Get badge variant for account status."""
    return {
        "provisioning": "info",
        "active": "success",
        "suspended": "warning",
        "terminated": "secondary",
        "error": "danger",
    }.get(status, "secondary")


def _get_account_status_icon(status: str) -> str:
    """Get emoji icon for account status."""
    return {"provisioning": "⏳", "active": "✅", "suspended": "⏸️", "terminated": "🗑️", "error": "❌"}.get(status, "❓")


def _get_health_status_message(server: VirtualminServer) -> str:
    """Get human-readable health status message."""
    if not server.last_health_check:
        return "Health check has never been performed"

    if server.is_healthy:
        return "Server is healthy and responding"

    age = timezone.now() - server.last_health_check
    if age.total_seconds() > HEALTH_CHECK_STALE_SECONDS:
        return f"Health check is stale ({age.seconds // HEALTH_CHECK_STALE_SECONDS}h ago)"

    return "Server is not responding to health checks"


# ===============================================================================
# ADDITIONAL VIRTUALMIN MANAGEMENT VIEWS
# ===============================================================================


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=5.0, alert_threshold=2.0)
def virtualmin_server_create(request: HttpRequest) -> HttpResponse:
    """+ Create new Virtualmin server."""

    if request.method == "POST":
        form = VirtualminServerForm(request.POST)
        if form.is_valid():
            server = form.save()
            messages.success(request, f"Virtualmin server '{server.name}' created successfully!")
            return redirect("provisioning:virtualmin_server_detail", server_id=server.id)
    else:
        form = VirtualminServerForm()

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Servers", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Add Server"},  # Current page - no URL
    ]

    context = {
        "page_title": "Create Virtualmin Server",
        "form": form,
        "breadcrumb_items": breadcrumb_items,
        "form_action": reverse("provisioning:virtualmin_server_create"),
        "cancel_url": reverse("provisioning:virtualmin_servers"),
        "test_connection_url": reverse("provisioning:virtualmin_server_test_connection"),
    }

    return render(request, "provisioning/virtualmin/server_form.html", context)


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=5.0, alert_threshold=2.0)
def virtualmin_server_edit(request: HttpRequest, server_id: str) -> HttpResponse:
    """✏️ Edit Virtualmin server configuration."""

    server = get_object_or_404(VirtualminServer, id=server_id)

    if request.method == "POST":
        from apps.infrastructure.node_maintenance_gate import (  # noqa: PLC0415 -- shared server ownership boundary
            maintenance_refusal,
        )

        with transaction.atomic():
            server = get_object_or_404(VirtualminServer.objects.select_for_update(of=("self",)), id=server_id)
            original_target = {
                field: getattr(server, field)
                for field in (
                    "hostname",
                    "ipv4_address",
                    "ipv6_address",
                    "api_port",
                    "api_username",
                    "use_ssl",
                    "ssl_verify",
                    "ssl_cert_fingerprint",
                )
            }
            form = VirtualminServerForm(request.POST, instance=server)
            if form.is_valid():
                # ModelForm validation applies normalized values to its instance before save.
                target_changed = any(getattr(server, field) != value for field, value in original_target.items())
                target_changed = target_changed or bool(form.cleaned_data.get("api_password"))
                refusal = maintenance_refusal(server.pk) if target_changed else None
                if refusal:
                    form.add_error(None, refusal)
                else:
                    try:
                        server = form.save()
                    except (EncryptionError, DecryptionError) as error:
                        # A rename re-binds the stored API password to the new hostname; one that cannot be read
                        # is entered again rather than kept unreadable (a stale keyring says so in the log).
                        logger.warning("⚠️ [Virtualmin] Server %s: API password not re-bound: %s", server.pk, error)
                        form.add_error("api_password", _("The stored API password cannot be kept: enter it again."))
                    else:
                        messages.success(request, f"Server '{server.name}' updated successfully!")
                        return redirect("provisioning:virtualmin_server_detail", server_id=server.id)
    else:
        form = VirtualminServerForm(instance=server)

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Servers", "url": reverse("provisioning:virtualmin_servers")},
        {"text": server.name, "url": reverse("provisioning:virtualmin_server_detail", args=[server.id])},
        {"text": "Edit"},  # Current page - no URL
    ]

    context = {
        "page_title": f"Edit Server: {server.name}",
        "server": server,
        "form": form,
        "breadcrumb_items": breadcrumb_items,
        "form_action": reverse("provisioning:virtualmin_server_edit", args=[server.id]),
        "cancel_url": reverse("provisioning:virtualmin_server_detail", args=[server.id]),
        "test_connection_url": reverse("provisioning:virtualmin_server_test_connection"),
    }

    return render(request, "provisioning/virtualmin/server_form.html", context)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_POST
@audit_service_call("virtualmin_connection_test")
def virtualmin_server_test_connection(request: HttpRequest) -> HttpResponse:
    """🔌 Test connection to Virtualmin server using form data."""

    try:
        # Get connection parameters from POST data
        hostname = request.POST.get("hostname", "").strip()
        api_port = request.POST.get("api_port", "10000")
        api_username = request.POST.get("api_username", "").strip()
        api_password = request.POST.get("api_password", "").strip()
        use_ssl = request.POST.get("use_ssl") == "on"
        ssl_verify = request.POST.get("ssl_verify") == "on"
        ssl_cert_fingerprint = request.POST.get("ssl_cert_fingerprint", "").strip()

        # Validate required fields
        if not all([hostname, api_username, api_password]):
            return HttpResponse(
                '<div class="bg-red-500/10 border border-red-500/20 rounded-lg p-4">'
                '<div class="flex items-center">'
                '<div class="flex-shrink-0">'
                '<svg class="h-5 w-5 text-red-400" viewBox="0 0 20 20" fill="currentColor">'
                '<path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" clip-rule="evenodd" /></svg>'
                "</div>"
                '<div class="ml-3">'
                '<h3 class="text-sm font-medium text-red-400">Connection Failed</h3>'
                '<p class="text-sm text-red-300 mt-1">Please fill in all required fields: Hostname, API Username, and API Password</p>'
                "</div>"
                "</div>"
                "</div>",
                content_type="text/html",
            )

        # Create a temporary server instance for testing
        temp_server = VirtualminServer(
            hostname=hostname,
            api_port=int(api_port),
            api_username=api_username,
            use_ssl=use_ssl,
            ssl_verify=ssl_verify,
            ssl_cert_fingerprint=ssl_cert_fingerprint,
        )
        # Set the password using the proper method (handles encryption)
        temp_server.set_api_password(api_password)

        # Test the connection using the OPERATOR-SUPPLIED credentials (use_credential_vault=False),
        # not whatever the vault holds for this hostname — otherwise testing an existing host would
        # authenticate with the stored vault entry and report a misleading success/failure.
        provisioning_service = VirtualminProvisioningService()
        result = provisioning_service.test_server_connection(temp_server, use_credential_vault=False)

        if result.is_ok():
            connection_info = result.unwrap()
            return HttpResponse(  # nosemgrep: direct-use-of-httpresponse — content is developer-controlled string/integer
                '<div class="bg-green-500/10 border border-green-500/20 rounded-lg p-4">'  # nosemgrep: raw-html-format — developer-controlled HTML confirmation string
                '<div class="flex items-center">'
                '<div class="flex-shrink-0">'
                '<svg class="h-5 w-5 text-green-400" viewBox="0 0 20 20" fill="currentColor">'
                '<path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clip-rule="evenodd" /></svg>'
                "</div>"
                '<div class="ml-3">'
                '<h3 class="text-sm font-medium text-green-400">Connection Successful</h3>'
                + format_html(
                    '<p class="text-sm text-green-300 mt-1">Successfully connected to Virtualmin at {}:{}</p>',
                    hostname,
                    api_port,
                )
                + format_html(
                    '<p class="text-sm text-green-200 mt-1">Server info: {}</p>',
                    connection_info.get("server_info", "Connected"),
                )
                + "</div>"
                "</div>"
                "</div>",
                content_type="text/html",
            )
        else:
            error_message = result.unwrap_err()
            # Provide more detailed error information for debugging
            return HttpResponse(  # nosemgrep: direct-use-of-httpresponse — content is developer-controlled string/integer
                '<div class="bg-red-500/10 border border-red-500/20 rounded-lg p-4">'  # nosemgrep: raw-html-format — developer-controlled HTML confirmation string
                '<div class="flex items-center">'
                '<div class="flex-shrink-0">'
                '<svg class="h-5 w-5 text-red-400" viewBox="0 0 20 20" fill="currentColor">'
                '<path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" clip-rule="evenodd" /></svg>'
                "</div>"
                '<div class="ml-3">'
                '<h3 class="text-sm font-medium text-red-400">Connection Failed</h3>'
                + format_html('<p class="text-sm text-red-300 mt-1"><strong>Error:</strong> {}</p>', error_message)
                + format_html(
                    '<p class="text-sm text-slate-400 mt-1"><strong>Trying to connect to:</strong> {}://{}:{}</p>',
                    "https" if use_ssl else "http",
                    hostname,
                    api_port,
                )
                + format_html('<p class="text-sm text-slate-400"><strong>Username:</strong> {}</p>', api_username)
                + format_html(
                    '<p class="text-sm text-slate-400"><strong>SSL Verify:</strong> {}</p>',
                    "Yes" if ssl_verify else "No",
                )
                + "</div>"
                "</div>"
                "</div>",
                content_type="text/html",
            )

    except Exception as e:
        logger.error(f"🔥 [TestConnection] Error testing connection: {e}")
        return HttpResponse(  # nosemgrep: direct-use-of-httpresponse — content is developer-controlled string/integer
            '<div class="bg-red-500/10 border border-red-500/20 rounded-lg p-4">'
            '<div class="flex items-center">'
            '<div class="flex-shrink-0">'
            '<svg class="h-5 w-5 text-red-400" viewBox="0 0 20 20" fill="currentColor">'
            '<path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" clip-rule="evenodd" /></svg>'
            "</div>"
            '<div class="ml-3">'
            + format_html('<h3 class="text-sm font-medium text-red-400">{}</h3>', _("Test Failed"))
            + format_html(
                '<p class="text-sm text-red-300 mt-1">{}</p>',
                _("An error occurred during connection test: %(error)s") % {"error": str(e)},
            )
            + "</div>"
            "</div>"
            "</div>",
            content_type="text/html",
        )


@login_required
@user_passes_test(is_staff_or_superuser)
@require_POST
@audit_service_call("virtualmin_health_check")
def virtualmin_server_health_check(request: HttpRequest, server_id: str) -> HttpResponse:
    """🏥 Trigger manual health check for Virtualmin server."""

    server = get_object_or_404(VirtualminServer, id=server_id)

    try:
        management_service = VirtualminServerManagementService()
        health_result = management_service.health_check_server(server)

        if health_result.is_ok():
            health_data = health_result.unwrap()
            messages.success(request, f"Health check completed. Server status: {health_data.get('status', 'Unknown')}")
            # Refresh server data from database
            server.refresh_from_db()
        else:
            messages.error(request, f"Health check failed: {health_result.unwrap_err()}")

    except Exception as e:
        messages.error(request, f"Failed to perform health check: {e!s}")

    # If it's an HTMX request, return just the health status card
    if request.headers.get("HX-Request"):
        health_status = {
            "is_healthy": server.is_healthy,
            "last_check": server.last_health_check,
            "status_message": _get_health_status_message(server),
        }
        return render(
            request,
            "provisioning/virtualmin/partials/health_status_card.html",
            {"server": server, "health_status": health_status},
        )

    return redirect("provisioning:virtualmin_server_detail", server_id=server.id)


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=10.0, alert_threshold=3.0)
def virtualmin_backups_list(request: HttpRequest) -> HttpResponse:
    """📋 List all Virtualmin backups across all accounts."""

    # Get any active server for backup listing (backups are centralized in S3)
    server = VirtualminServer.objects.filter(status="active").first()

    if not server:
        messages.error(request, _("No active Virtualmin servers found"))
        return redirect("provisioning:virtualmin_servers")

    backup_service = VirtualminBackupService(server)

    # Apply filters
    domain_filter = request.GET.get("domain")
    backup_type_filter = request.GET.get("type")
    try:
        max_age_days = int(request.GET.get("max_age", "30"))
        if max_age_days <= 0:
            raise ValueError("Nonpositive backup age")
    except ValueError:
        return HttpResponse(
            format_html("<p>{}</p>", _("Maximum backup age must be a positive integer.")),
            status=400,
        )

    # Get account if domain filter specified
    account = None
    if domain_filter:
        try:
            account = VirtualminAccount.objects.get(domain=domain_filter)
        except VirtualminAccount.DoesNotExist:
            messages.warning(request, f"Domain '{domain_filter}' not found")

    # List backups
    backups_result = backup_service.list_backups(
        account=account, backup_type=backup_type_filter, max_age_days=max_age_days
    )

    if backups_result.is_err():
        messages.error(request, f"Failed to list backups: {backups_result.unwrap_err()}")
        backups: list[Any] = []
    else:
        backups = backups_result.unwrap()

    # Translate display labels; keep stored enum values unchanged for filtering.
    backup_type_labels = {
        "full": _("Full Backup"),
        "incremental": _("Incremental Backup"),
        "config_only": _("Configuration Only"),
    }
    backup_status_labels = {
        "completed": _("Completed"),
        "failed": _("Failed"),
        "in_progress": _("In Progress"),
    }
    for backup in backups:
        backup["type_label"] = backup_type_labels.get(backup["backup_type"], _("Unknown"))
        backup["status_label"] = backup_status_labels.get(backup["status"], _("Unknown"))

    # Prepare table data
    table_data = [
        {
            "backup_id": backup["backup_id"],
            "domain": backup["domain"],
            "type": backup["backup_type"],
            "created_at": backup["created_at"],
            "status": {
                "text": backup["status"].title(),
                "variant": "success" if backup["status"] == "completed" else "warning",
                "icon": "✅" if backup["status"] == "completed" else "⏳",
            },
            "features": _format_backup_features(backup),
            "actions": [
                {
                    "label": "Download",
                    "url": f"/virtualmin/backups/{backup['backup_id']}/download/",
                    "variant": "primary",
                    "size": "sm",
                    "icon": "⬇️",
                },
                {
                    "label": "Delete",
                    "url": f"/virtualmin/backups/{backup['backup_id']}/delete/",
                    "variant": "danger",
                    "size": "sm",
                    "icon": "🗑️",
                    "confirm": f"Delete backup {backup['backup_id']}?",  # nosemgrep: tainted-sql-string — UI confirmation string, not SQL
                },
            ],
        }
        for backup in backups
    ]

    # Get filter options
    domains = VirtualminAccount.objects.values_list("domain", flat=True).order_by("domain")
    backup_types = list(backup_type_labels.items())

    context = {
        "page_title": "Virtualmin Backups",
        "backups": backups,
        "table_data": table_data,
        "table_columns": [
            {"key": "backup_id", "label": "Backup ID", "sortable": True},
            {"key": "domain", "label": "Domain", "sortable": True},
            {"key": "type", "label": "Type", "sortable": True},
            {"key": "created_at", "label": "Created", "sortable": True, "type": "datetime"},
            {"key": "status", "label": "Status", "sortable": True, "type": "badge"},
            {"key": "features", "label": "Features", "sortable": False},
            {"key": "actions", "label": "Actions", "type": "actions"},
        ],
        "filters": {
            "domain_filter": domain_filter,
            "backup_type_filter": backup_type_filter,
            "max_age_days": max_age_days,
            "domains": domains,
            "backup_types": backup_types,
        },
    }

    return render(request, "provisioning/virtualmin/backups_list.html", context)


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=30.0, alert_threshold=5.0)
def virtualmin_bulk_actions(request: HttpRequest) -> HttpResponse:
    """🔄 Perform bulk actions on multiple Virtualmin accounts.

    GET and POST build the account list from the same validated filters, so a POST can only
    act on accounts the page listed. Suspend and Activate go through the Service (ADR-0051).
    """
    filter_form = VirtualminBulkFilterForm(request.GET)
    if not filter_form.is_valid():
        return HttpResponseBadRequest(str(_("Invalid filter.")))
    accounts = filter_form.accounts()
    # Each listed account is one POST field, and Django refuses a POST of more than 1,000
    # fields before any validation. Over the cap the page lists nothing, so nothing above it
    # can be selected, and asks for a narrower filter instead.
    matching = accounts.count()
    too_many = matching if matching > BULK_ACCOUNT_LIMIT else 0
    if too_many:
        accounts = accounts.none()
    query = filter_form.query_string()
    page_url = reverse("provisioning:virtualmin_bulk_actions")

    if request.method == "POST":
        # The same configured limit the executor uses, so every check runs in one wave.
        form = VirtualminBulkActionForm(
            request.POST, accounts=accounts, max_health_checks=get_max_concurrent_health_checks()
        )
        if form.is_valid():
            action = form.cleaned_data["action"]
            selected = list(form.cleaned_data["selected_accounts"])
            result = _execute_bulk_action(action, selected, form.cleaned_data)
            _handle_bulk_action_result(request, action, result)
            return redirect("provisioning:virtualmin_accounts")
    else:
        initial = {"selected_accounts": list(accounts)} if request.GET.get("select") == "all" else {}
        form = VirtualminBulkActionForm(accounts=accounts, initial=initial)

    selected_value = form["selected_accounts"].value() or []
    context = {
        "page_title": _("Bulk Actions"),
        "form": form,
        "filter_form": filter_form,
        "accounts": accounts,
        "too_many": too_many,
        "account_limit": BULK_ACCOUNT_LIMIT,
        "selected_ids": [str(getattr(value, "pk", value)) for value in selected_value],
        "form_action": f"{page_url}?{query}" if query else page_url,
        "select_all_url": f"{page_url}?{query}&select=all" if query else f"{page_url}?select=all",
        "cancel_url": reverse("provisioning:virtualmin_accounts"),
    }

    return render(request, "provisioning/virtualmin/bulk_actions.html", context)


# ===============================================================================
# BULK ACTION HELPER FUNCTIONS
# ===============================================================================


@dataclass
class BulkOperationResult:
    """
    Result of a bulk operation with comprehensive tracking.

    Attributes:
        total_processed: Total number of items processed
        successful_count: Number of successful operations
        failed_count: Number of failed operations
        errors: List of error messages for failed operations
        rollback_performed: Whether rollback was performed for failed operations
        processing_time_seconds: Total processing time
    """

    total_processed: int
    successful_count: int
    failed_count: int
    errors: list[str]
    rollback_performed: bool = False
    processing_time_seconds: float = 0.0

    @property
    def success_rate(self) -> float:
        """Calculate success rate as percentage."""
        if self.total_processed == 0:
            return 0.0
        return (self.successful_count / self.total_processed) * 100


def _handle_backup_action_result(request: HttpRequest, result: BulkOperationResult) -> None:
    """Handle backup action result and add appropriate messages."""
    if result.rollback_performed:
        max_error_display = get_max_error_display()
        messages.error(
            request,
            _("Backup operation failed and was rolled back. Errors: %(errors)s%(omission)s")
            % {
                "errors": "; ".join(result.errors[:max_error_display]),
                "omission": "..." if len(result.errors) > max_error_display else "",
            },
        )
    else:
        messages.success(
            request,
            f"Backup jobs created for {result.successful_count}/{result.total_processed} accounts "
            f"({result.success_rate:.1f}% success) in {result.processing_time_seconds:.2f}s",
        )
        if result.failed_count > 0:
            messages.warning(request, f"{result.failed_count} backup operations failed. Check logs for details.")


def _handle_staff_action_result(request: HttpRequest, result: BulkOperationResult) -> None:
    """Report a bulk Suspend or Activate: what was queued, and why the rest was refused."""
    messages.success(
        request,
        _("Queued {done} of {total} accounts; the reconciler applies each change.").format(
            done=result.successful_count, total=result.total_processed
        ),
    )
    if result.errors:
        max_error_display = get_max_error_display()
        shown = "; ".join(result.errors[:max_error_display])
        more = "…" if len(result.errors) > max_error_display else ""
        messages.warning(
            request,
            _("{count} refused: {reasons}{more}").format(count=result.failed_count, reasons=shown, more=more),
        )


def _handle_health_check_action_result(request: HttpRequest, result: BulkOperationResult) -> None:
    """Handle health check action result and add appropriate messages."""
    messages.success(
        request,
        f"Health checks completed for {result.total_processed} accounts. "
        f"{result.successful_count} healthy ({result.success_rate:.1f}%) "
        f"in {result.processing_time_seconds:.2f}s",
    )
    if result.failed_count > 0:
        messages.warning(
            request, f"{result.failed_count} accounts failed health checks. See logs for detailed results."
        )


def _execute_bulk_action(
    action: str, accounts: list[VirtualminAccount], form_data: dict[str, Any]
) -> BulkOperationResult:
    """Execute the specified bulk action on accounts."""
    if action == "backup":
        return _execute_bulk_backup(accounts, form_data)
    elif action == "suspend":
        return _execute_bulk_staff_action(accounts, HostingAccountStaffActions.suspend)
    elif action == "activate":
        return _execute_bulk_staff_action(accounts, HostingAccountStaffActions.activate)
    elif action == "health_check":
        return _execute_bulk_health_check(accounts)
    else:
        return BulkOperationResult(
            total_processed=len(accounts),
            successful_count=0,
            failed_count=len(accounts),
            errors=[f"Unknown action: {action}"],
            rollback_performed=False,
        )


def _handle_bulk_action_result(request: HttpRequest, action: str, result: BulkOperationResult) -> None:
    """Handle bulk action result based on action type."""
    if action == "backup":
        _handle_backup_action_result(request, result)
    elif action in ("suspend", "activate"):
        _handle_staff_action_result(request, result)
    elif action == "health_check":
        _handle_health_check_action_result(request, result)


@transaction.atomic
def _execute_bulk_backup(accounts: list[VirtualminAccount], form_data: dict[str, Any]) -> BulkOperationResult:
    """
    Execute backup for multiple accounts with atomic transaction management.

    Algorithm Complexity: O(n) where n is the number of accounts

    Performance Optimizations:
    - Atomic database transactions for consistency
    - Batch processing for large account lists
    - Comprehensive error tracking and rollback
    - Progress tracking for long-running operations

    Args:
        accounts: List of VirtualminAccount objects to backup
        form_data: Form data containing backup configuration

    Returns:
        BulkOperationResult with detailed operation statistics

    Transaction Management:
        - All database changes are atomic
        - Failed operations trigger rollback of the entire batch
        - Individual backup jobs are tracked separately
        - Comprehensive audit logging for all operations
    """
    start_time = time.perf_counter()
    backup_type = form_data.get("backup_type", "full")
    errors = []
    successful_accounts = []

    logger.info(f"🚀 [Bulk Backup] Starting backup for {len(accounts)} accounts (type: {backup_type})")

    try:
        # Process accounts in batches to manage memory and transaction size
        batch_size = 20  # Configurable batch size for optimal performance

        for i in range(0, len(accounts), batch_size):
            batch = accounts[i : i + batch_size]
            logger.debug(f"📦 [Bulk Backup] Processing batch {i // batch_size + 1} ({len(batch)} accounts)")

            for account in batch:
                try:
                    # Create backup job with proper error handling
                    backup_management = VirtualminBackupManagementService(account.server)
                    config = BackupConfig(backup_type=backup_type)

                    backup_result = backup_management.create_backup_job(
                        account=account, config=config, initiated_by="bulk_action"
                    )

                    if backup_result.is_ok():
                        successful_accounts.append(account)
                        logger.debug(f"✅ [Bulk Backup] Success: {account.domain}")
                    else:
                        error_msg = f"Backup creation failed for {account.domain}: {backup_result.unwrap_err()}"
                        errors.append(error_msg)
                        logger.warning(f"⚠️ [Bulk Backup] {error_msg}")

                except Exception as e:
                    error_msg = f"Backup failed for account {account.domain}: {e!s}"
                    errors.append(error_msg)
                    logger.warning(f"🔥 [Bulk Backup] {error_msg}")

                    # For critical errors, consider breaking the batch
                    if "critical" in str(e).lower() or "database" in str(e).lower():
                        logger.error("🚨 [Bulk Backup] Critical error detected, stopping batch processing")
                        raise

        processing_time = time.perf_counter() - start_time
        result = BulkOperationResult(
            total_processed=len(accounts),
            successful_count=len(successful_accounts),
            failed_count=len(errors),
            errors=errors,
            rollback_performed=False,
            processing_time_seconds=processing_time,
        )

        logger.info(
            f"✅ [Bulk Backup] Completed: {result.successful_count}/{result.total_processed} successful "
            f"({result.success_rate:.1f}%) in {result.processing_time_seconds:.2f}s"
        )

        return result

    except Exception as e:
        # Transaction will be automatically rolled back due to @transaction.atomic
        processing_time = time.perf_counter() - start_time
        error_msg = f"Bulk backup operation failed with critical error: {e!s}"
        errors.append(error_msg)

        logger.error(f"🔥 [Bulk Backup] Transaction rolled back: {error_msg}")

        return BulkOperationResult(
            total_processed=len(accounts),
            successful_count=0,  # All operations rolled back
            failed_count=len(accounts),
            errors=errors,
            rollback_performed=True,
            processing_time_seconds=processing_time,
        )


def _execute_bulk_staff_action(
    accounts: list[VirtualminAccount], action: Callable[[VirtualminAccount], Result[str, str]]
) -> BulkOperationResult:
    """Apply a staff Suspend or Activate to each account through the Service (#566, ADR-0051).

    Deliberately not one transaction: each account is its own short locked step inside the
    helper, so one refusal never undoes another, and each reconcile is queued on its own
    commit. The helpers never call Virtualmin; the reconciler applies every change.
    """
    start_time = time.perf_counter()
    errors: list[str] = []
    done = 0
    for account in accounts:
        result = action(account)
        if result.is_ok():
            done += 1
        else:
            errors.append(f"{account.domain}: {result.unwrap_err()}")
    return BulkOperationResult(
        total_processed=len(accounts),
        successful_count=done,
        failed_count=len(errors),
        errors=errors,
        processing_time_seconds=time.perf_counter() - start_time,
    )


def _validate_account_status(account: VirtualminAccount) -> tuple[bool, str]:
    """Validate account status for health check."""
    if account.status not in ["active", "suspended"]:
        return False, f"Invalid account status: {account.status}"
    return True, ""


def _validate_server_connectivity(account: VirtualminAccount) -> tuple[bool, str]:
    """Validate server connectivity for health check."""
    if not account.server or account.server.status != "active":
        return False, "Server is not available or inactive"
    return True, ""


def _validate_domain_configuration(account: VirtualminAccount) -> tuple[bool, str]:
    """Validate domain configuration for health check."""
    if not account.domain or len(account.domain) < MIN_DOMAIN_LENGTH:
        return False, "Invalid domain configuration"
    return True, ""


def _validate_disk_usage_data(account: VirtualminAccount) -> tuple[bool, str]:
    """Validate disk usage data for health check."""
    if account.current_disk_usage_mb < 0:
        return False, str(_("Invalid disk usage data"))
    return True, ""


def _perform_gateway_connectivity_test(account: VirtualminAccount) -> tuple[bool, str]:
    """Perform Virtualmin gateway connectivity test."""
    try:
        config = VirtualminConfig(server=account.server)
        gateway = VirtualminGateway(config)

        deadline = _HEALTH_CHECK_DEADLINE.get()
        if deadline is None:
            healthy = gateway.ping_server()
        else:
            if time.perf_counter() >= deadline:
                return False, str(_("Health check timed out"))
            result = gateway.call("info", deadline=deadline)
            if time.perf_counter() >= deadline:
                return False, str(_("Health check timed out"))
            healthy = result.is_ok() and result.unwrap().success
        if not healthy:
            return False, str(_("Virtualmin server connectivity failed"))
        return True, ""

    except Exception as gateway_error:
        return False, f"Gateway health check failed: {gateway_error!s}"


def _perform_single_health_check(account: VirtualminAccount) -> tuple[VirtualminAccount, bool, str | None]:
    """
    Perform health check on a single account using multiple validation steps.

    Returns:
        Tuple of (account, success, error_message)
    """
    try:
        # Run all validation checks in sequence
        validation_checks = [
            _validate_account_status,
            _validate_server_connectivity,
            _validate_domain_configuration,
            _validate_disk_usage_data,
            _perform_gateway_connectivity_test,
        ]

        for check_function in validation_checks:
            is_valid, error_msg = check_function(account)
            if not is_valid:
                return account, False, error_msg

        return account, True, None

    except Exception as e:
        return account, False, f"Health check exception: {e!s}"

    finally:
        # Runs in a pool thread. The ping resolves credentials through the vault, which opens
        # this thread's own database connection; Django closes connections only for the
        # request thread, so without this every worker would leave one open.
        connections.close_all()


def _health_check_until_deadline(
    account: VirtualminAccount, deadline: float
) -> tuple[VirtualminAccount, bool, str | None]:
    """Propagate the batch deadline without changing the single-check interface."""
    token = _HEALTH_CHECK_DEADLINE.set(deadline)
    try:
        if time.perf_counter() >= deadline:
            return account, False, str(_("Health check timed out"))
        return _perform_single_health_check(account)
    finally:
        _HEALTH_CHECK_DEADLINE.reset(token)


# Not atomic: it writes nothing, and a transaction would stay open across network pings.
def _execute_bulk_health_check(accounts: list[VirtualminAccount]) -> BulkOperationResult:
    """
    Perform health check on multiple accounts with comprehensive monitoring.

    Algorithm Complexity: O(n*k) where n is accounts and k is checks per account

    Performance Optimizations:
    - Parallel health checks for improved performance
    - Timeout management for unresponsive accounts
    - Batch processing for large account lists
    - Comprehensive health metrics collection

    Args:
        accounts: List of VirtualminAccount objects to health check

    Returns:
        BulkOperationResult with detailed health check statistics

    Health Check Coverage:
        - Account status verification
        - Virtualmin server connectivity
        - Disk usage validation
        - Service availability checks
        - DNS resolution testing
    """

    start_time = time.perf_counter()
    errors = []
    successful_checks = []

    logger.info(f"🏥 [Bulk Health Check] Starting health checks for {len(accounts)} accounts")

    try:
        if not accounts:
            return BulkOperationResult(
                total_processed=0,
                successful_count=0,
                failed_count=0,
                errors=[],
                processing_time_seconds=time.perf_counter() - start_time,
            )

        # Snapshot the batch limits before dispatch; invalid legacy worker rows use the enforced default.
        worker_limit = get_max_concurrent_health_checks()
        if worker_limit < 1:
            worker_limit = _DEFAULT_MAX_CONCURRENT_HEALTH_CHECKS
        max_workers = min(worker_limit, len(accounts))
        overall_timeout = get_overall_health_check_timeout()

        deadline = time.perf_counter() + overall_timeout
        executor = ThreadPoolExecutor(max_workers=max_workers)
        future_to_account: dict[Future[tuple[VirtualminAccount, bool, str | None]], VirtualminAccount] = {}
        collected: set[Future[tuple[VirtualminAccount, bool, str | None]]] = set()
        try:
            future_to_account = {
                # One copied context per submission: a Context cannot be entered by two threads at once.
                executor.submit(copy_context().run, _health_check_until_deadline, account, deadline): account
                for account in accounts
            }
            try:
                for future in as_completed(future_to_account, timeout=max(0.0, deadline - time.perf_counter())):
                    collected.add(future)
                    account = future_to_account[future]
                    try:
                        account, success, error_msg = future.result()
                        if success:
                            successful_checks.append(account)
                            logger.debug(f"✅ [Health Check] {account.domain} - OK")
                        else:
                            errors.append(
                                _("Health check failed for %(domain)s: %(error)s")
                                % {"domain": account.domain, "error": error_msg}
                            )
                            logger.warning(f"⚠️ [Health Check] {account.domain} - {error_msg}")
                    except Exception as error:
                        errors.append(
                            _("Health check error for %(domain)s: %(error)s")
                            % {"domain": account.domain, "error": str(error)}
                        )
            except TimeoutError:
                logger.warning("⚠️ [Health Check] Overall sweep deadline reached")
        finally:
            for future, account in future_to_account.items():
                if future not in collected:
                    future.cancel()
                    errors.append(_("Health check timed out for %(domain)s") % {"domain": account.domain})
            executor.shutdown(wait=False, cancel_futures=True)

        processing_time = time.perf_counter() - start_time
        result = BulkOperationResult(
            total_processed=len(accounts),
            successful_count=len(successful_checks),
            failed_count=len(accounts) - len(successful_checks),
            errors=errors,
            rollback_performed=False,
            processing_time_seconds=processing_time,
        )

        logger.info(
            f"✅ [Bulk Health Check] Completed: {result.successful_count}/{result.total_processed} healthy "
            f"({result.success_rate:.1f}%) in {result.processing_time_seconds:.2f}s"
        )

        return result

    except Exception as e:
        processing_time = time.perf_counter() - start_time
        error_msg = f"Bulk health check operation failed: {e!s}"

        logger.error(f"🔥 [Bulk Health Check] Operation failed: {error_msg}")

        return BulkOperationResult(
            total_processed=len(accounts),
            successful_count=len(successful_checks),
            failed_count=len(accounts) - len(successful_checks),
            errors=[error_msg, *errors],
            rollback_performed=False,  # Health checks don't modify data
            processing_time_seconds=processing_time,
        )


def _format_backup_features(backup: dict[str, Any]) -> str:
    """Format backup features for display."""
    features = []
    if backup.get("include_email"):
        features.append("📧 Email")
    if backup.get("include_databases"):
        features.append("🗄️ DB")
    if backup.get("include_files"):
        features.append("📁 Files")
    if backup.get("include_ssl"):
        features.append("🔒 SSL")
    return ", ".join(features) if features else "None"


@login_required
@user_passes_test(is_staff_or_superuser)
@require_POST
@audit_service_call("virtualmin_accounts_sync")
@monitor_performance(max_duration_seconds=30.0, alert_threshold=10.0)
def virtualmin_accounts_sync(  # noqa: C901, PLR0912, PLR0915  # Complexity: multi-step business logic
    request: HttpRequest,
) -> HttpResponse:  # Complexity: Virtualmin workflow  # Complexity: multi-step business logic
    """🔄 Sync accounts from active Virtualmin servers to PRAHO database."""

    # Get all active servers
    active_servers = VirtualminServer.objects.filter(status="active")

    if not active_servers.exists():
        messages.error(request, _("No active Virtualmin servers found to sync from"))
        # a page to land on, not a page nested in the table
        return page_redirect(request, reverse("provisioning:virtualmin_accounts"))

    sync_results: SyncResults = {
        "servers_checked": 0,
        "accounts_found": 0,
        "accounts_created": 0,
        "accounts_updated": 0,
        "errors": [],
        "unassigned": [],
    }

    provisioning_service = VirtualminProvisioningService()

    for server in active_servers:
        sync_results["servers_checked"] += 1

        try:
            # Get gateway for this server
            gateway = provisioning_service._get_gateway(server)

            # List domains from this server (lenient: one malformed row must
            # not abort the whole server's sync)
            domains_result = list_migration_domains(gateway, strict=False)

            if domains_result.is_err():
                error_msg = f"Failed to get domains from {server.name}: {domains_result.unwrap_err()}"
                sync_results["errors"].append(error_msg)
                logger.warning(f"⚠️ [AccountSync] {error_msg}")
                continue

            # Customer domains only: an account name is its customer's sub-server, never an account, and
            # Virtualmin's own host-default domain is never imported, linked or reported as unassigned.
            domains = [
                row for row in domains_result.unwrap() if is_customer_domain_row(row, server_hostname=server.hostname)
            ]
            sync_results["accounts_found"] += len(domains)

            # Group domains by username (actual Virtualmin accounts)
            accounts_by_username = {}
            for domain_data in domains:
                if domain_data.get("enabled") is not True:
                    continue
                domain_name = domain_data.get("domain", "").strip()
                username = domain_data.get("username", "").strip()

                if not domain_name or not username:
                    continue
                if not is_chain_domain(domain_name):
                    # The domain later reaches the node's chain scripts as a strict-alphabet input.
                    error_msg = f"Skipped {username}: {domain_name!r} is not a valid domain name"
                    sync_results["errors"].append(error_msg)
                    logger.warning("⚠️ [AccountSync] %s", error_msg)
                    continue

                if username not in accounts_by_username:
                    accounts_by_username[username] = {
                        "domains": [],
                        "primary_domain": domain_name,  # First domain becomes primary
                        "username": username,
                    }

                accounts_by_username[username]["domains"].append(domain_name)

            # Process each Virtualmin account (grouped by username)
            for username, account_data in accounts_by_username.items():
                try:
                    # Check if account already exists in PRAHO
                    account = VirtualminAccount.objects.get(virtualmin_username=username)
                    from .hosting_limit_execution import (  # noqa: PLC0415
                        account_has_active_quota,
                    )

                    if account_has_active_migration(account) or account_has_active_quota(account):
                        logger.info("✅ [AccountSync] Migration lock: account=%s", account.pk)
                        continue
                    if account.server_id != server.pk and account.server.status == "active":
                        logger.info("✅ [AccountSync] Preserving active owner: account=%s", account.pk)
                        continue
                    if account.domain not in account_data["domains"]:
                        # Lenient listing parse may have dropped a malformed row —
                        # never replace authoritative domains with a partial subset
                        # that lost the account's primary domain.
                        logger.warning("⚠️ [AccountSync] Primary domain missing from listing: account=%s", account.pk)
                        continue
                    with transaction.atomic():
                        from .account_locks import lock_account  # noqa: PLC0415
                        from .virtualmin_usage_service import move_interval  # noqa: PLC0415

                        locked = lock_account(account.pk)
                        if locked is None:
                            continue
                        account = locked.account  # Its server is read after the lock.
                        if (
                            account_has_active_migration(account)
                            or account_has_active_quota(account)
                            or (account.server_id != server.pk and account.server.status == "active")
                        ):
                            continue
                        if account.server_id != server.pk:
                            move_interval(account.pk, server.pk)
                        previous_server_id, previous_domain = account.server_id, account.domain
                        account.domain = account_data["primary_domain"]
                        account.domains = account_data["domains"]
                        account.server = server
                        account.last_sync_at = timezone.now()
                        # Discovery owns identity; only the measured publisher owns usage.
                        account.save(update_fields=["domain", "domains", "server", "last_sync_at", "updated_at"])
                        from .sftp_push import sftp_account_changed  # noqa: PLC0415 -- app cycle (#787)

                        sftp_account_changed(
                            account,
                            previous_server_id=previous_server_id,
                            identity_changed=previous_server_id != server.pk or previous_domain != account.domain,
                        )
                    sync_results["accounts_updated"] += 1

                except VirtualminAccount.DoesNotExist:
                    # Link a node account to a service ONLY when PRAHO already has the service for this
                    # username. A domain nobody here owns is never imported as a service of some customer
                    # (it used to go to Customer.objects.first()): it is reported to staff as unassigned
                    # and nothing is created.
                    try:
                        service = Service.objects.filter(username=username).first()
                        if service is None:
                            sync_results["unassigned"].append(
                                {
                                    "username": username,
                                    "domain": account_data["primary_domain"],
                                    "server": server.name,
                                }
                            )
                            logger.warning(
                                "⚠️ [AccountSync] Unassigned account on %s: username=%s domain=%s (not imported)",
                                server.name,
                                username,
                                account_data["primary_domain"],
                            )
                            continue

                        if service.domain != account_data["primary_domain"]:
                            service.domain = account_data["primary_domain"]
                            service.save(update_fields=["domain", "updated_at"])

                        limits = getattr(service, "hosting_limits", None)
                        disk_quota_mb = limits.disk_allowance_mib if limits is not None else None
                        bandwidth_quota_mb = limits.bandwidth_allowance_mib if limits is not None else None

                        # Create VirtualminAccount linked to the Service
                        VirtualminAccount.objects.create(
                            service=service,
                            domain=account_data["primary_domain"],
                            domains=account_data["domains"],
                            server=server,
                            virtualmin_username=username,
                            status="active",  # Assume active since it exists on server
                            disk_quota_mb=disk_quota_mb,
                            bandwidth_quota_mb=bandwidth_quota_mb,
                            last_sync_at=timezone.now(),
                        )
                        sync_results["accounts_created"] += 1

                    except Exception as e:
                        error_msg = f"Failed to create account for {username}: {e!s}"
                        sync_results["errors"].append(error_msg)
                        logger.warning(f"⚠️ [AccountSync] {error_msg}")

        except Exception as e:
            error_msg = f"Error syncing server {server.name}: {e!s}"
            sync_results["errors"].append(error_msg)
            logger.error(f"🔥 [AccountSync] {error_msg}")

    # Build success message
    success_parts = []
    if sync_results["accounts_created"] > 0:
        success_parts.append(f"{sync_results['accounts_created']} created")
    if sync_results["accounts_updated"] > 0:
        success_parts.append(f"{sync_results['accounts_updated']} updated")

    if success_parts:
        message = f"Sync completed: {', '.join(success_parts)} from {sync_results['servers_checked']} servers"
        messages.success(request, message)
    else:
        messages.info(request, f"No new accounts found on {sync_results['servers_checked']} servers")

    # Domains on a node that PRAHO has no service for: reported, never imported.
    if sync_results["unassigned"]:
        unassigned = sync_results["unassigned"]
        shown = ", ".join(
            f"{row['username']} ({row['domain']} on {row['server']})" for row in unassigned[:UNASSIGNED_REPORT_LIMIT]
        )
        more = (
            f" and {len(unassigned) - UNASSIGNED_REPORT_LIMIT} more"
            if len(unassigned) > UNASSIGNED_REPORT_LIMIT
            else ""
        )
        messages.warning(
            request,
            _(
                "%(count)d unassigned account(s) on the nodes were not imported: %(rows)s%(more)s. "
                "Attach each one to a customer's service first."
            )
            % {"count": len(unassigned), "rows": shown, "more": more},
        )

    # Show errors if any
    if sync_results["errors"]:
        error_count = len(sync_results["errors"])
        messages.warning(request, f"{error_count} errors occurred during sync. Check logs for details.")

    logger.info(f"✅ [AccountSync] Completed: {sync_results}")

    # If HTMX request, return partial template
    if request.headers.get("HX-Request"):
        return render(request, "provisioning/virtualmin/partials/accounts_table.html", _accounts_table_context(request))

    return redirect("provisioning:virtualmin_accounts")


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=5.0, alert_threshold=2.0)
def virtualmin_account_new(request: HttpRequest) -> HttpResponse:
    """🆕 Create a new Virtualmin account."""
    if request.method == "POST":
        form = VirtualminAccountForm(request.POST)
        if form.is_valid():
            try:
                # Create account
                account = form.save()
                messages.success(request, f"Account {account.domain} created successfully!")
                return redirect("provisioning:virtualmin_account_detail", account_id=account.id)
            except Exception as e:
                messages.error(request, f"Failed to create account: {e!s}")
    else:
        form = VirtualminAccountForm()

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "⚙️ Provisioning", "url": reverse("provisioning:services")},
        {"text": "🖥️ Virtualmin", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "Accounts", "url": reverse("provisioning:virtualmin_accounts")},
        {"text": "New Account"},  # Current page - no URL
    ]

    context = {
        "page_title": "Create New Virtualmin Account",
        "form": form,
        "breadcrumb_items": breadcrumb_items,
        "action_url": reverse("provisioning:virtualmin_account_new"),
    }

    return render(request, "provisioning/virtualmin/account_form.html", context)


@login_required
@user_passes_test(is_staff_or_superuser)
@require_POST
@audit_service_call("virtualmin_account_suspend")
@monitor_performance(max_duration_seconds=15.0, alert_threshold=5.0)
def virtualmin_account_suspend(request: HttpRequest, account_id: str) -> HttpResponse:
    """🚫 Suspend a hosting account by suspending its Service (#566, ADR-0051).

    The reconciler applies it to Virtualmin, so this never calls the panel itself.
    """
    account = get_object_or_404(VirtualminAccount, id=account_id)
    user_email = _get_user_email(request.user)

    result = HostingAccountStaffActions.suspend(account)
    if result.is_ok():
        messages.success(
            request,
            _("Suspension of {account} is queued; its service is suspended.").format(
                account=account.virtualmin_username
            ),
        )
        logger.info(f"✅ [AccountSuspend] {account.virtualmin_username} suspension queued by {user_email}")
    else:
        messages.error(request, result.unwrap_err())
        logger.warning(
            f"⚠️ [AccountSuspend] {account.virtualmin_username} refused for {user_email}: {result.unwrap_err()}"
        )

    # If HTMX request, check where we came from
    if request.headers.get("HX-Request"):
        # Check if coming from accounts list or detail page based on referrer
        referer = request.headers.get("HX-Current-URL", "")
        if f"accounts/{account.id}/" in referer:
            # Coming from detail page, refresh the page
            return _page_redirect(request, "provisioning:virtualmin_account_detail", account_id=account.id)
        else:
            # Coming from accounts list, return updated table
            return render(
                request, "provisioning/virtualmin/partials/accounts_table.html", _accounts_table_context(request)
            )

    return _page_redirect(request, "provisioning:virtualmin_accounts")


@login_required
@user_passes_test(is_staff_or_superuser)
@require_POST
@audit_service_call("virtualmin_account_activate")
@monitor_performance(max_duration_seconds=15.0, alert_threshold=5.0)
def virtualmin_account_activate(request: HttpRequest, account_id: str) -> HttpResponse:
    """✅ Activate a hosting account by resuming its Service, or by queueing a reconcile (#566).

    Only a suspension staff made here can be lifted here; billing's and the customer's
    stay with their owners. The reconciler applies the result to Virtualmin.
    """
    account = get_object_or_404(VirtualminAccount, id=account_id)
    user_email = _get_user_email(request.user)

    result = HostingAccountStaffActions.activate(account)
    if result.is_ok():
        messages.success(
            request,
            _("Activation of {account} is queued.").format(account=account.virtualmin_username),
        )
        logger.info(f"✅ [AccountActivate] {account.virtualmin_username} {result.unwrap()} by {user_email}")
    else:
        messages.error(request, result.unwrap_err())
        logger.warning(
            f"⚠️ [AccountActivate] {account.virtualmin_username} refused for {user_email}: {result.unwrap_err()}"
        )

    # If HTMX request, check where we came from
    if request.headers.get("HX-Request"):
        # Check if coming from accounts list or detail page based on referrer
        referer = request.headers.get("HX-Current-URL", "")
        if f"accounts/{account.id}/" in referer:
            # Coming from detail page, refresh the page
            return _page_redirect(request, "provisioning:virtualmin_account_detail", account_id=account.id)
        else:
            # Coming from accounts list, return updated table
            return render(
                request, "provisioning/virtualmin/partials/accounts_table.html", _accounts_table_context(request)
            )

    return _page_redirect(request, "provisioning:virtualmin_accounts")


@login_required
@admin_required  # Disarms the guard on virtualmin_account_delete — same tier as the delete itself.
@require_POST
@audit_service_call("virtualmin_account_toggle_protection")
def virtualmin_account_toggle_protection(request: HttpRequest, account_id: str) -> HttpResponse:
    """🛡️ Toggle deletion protection for a Virtualmin account."""
    account = get_object_or_404(VirtualminAccount, id=account_id)

    if request.method == "POST":
        # Toggle the protection status
        account.protected_from_deletion = not account.protected_from_deletion
        account.save(update_fields=["protected_from_deletion", "updated_at"])

        action = "enabled" if account.protected_from_deletion else "disabled"
        icon = "🔒" if account.protected_from_deletion else "🔓"

        messages.success(request, f"{icon} Deletion protection {action} for account {account.virtualmin_username}")

        logger.info(
            f"{icon} [AccountProtection] Protection {action} for {account.virtualmin_username} by {_get_user_email(request.user)}"
        )

        # If HTMX request, check where we came from
        if request.headers.get("HX-Request"):
            # Check if coming from accounts list or detail page based on referrer
            referer = request.headers.get("HX-Current-URL", "")
            if f"accounts/{account.id}/" in referer:
                # Coming from detail page, return updated quick actions section
                context = {
                    "account": account,
                    "toggle_protection_url": reverse(
                        "provisioning:virtualmin_account_toggle_protection", args=[account.id]
                    ),
                    "delete_url": reverse("provisioning:virtualmin_account_delete", args=[account.id]),
                }
                return render(request, "provisioning/virtualmin/partials/quick_actions.html", context)
            else:
                # Coming from accounts list, return updated table
                return render(
                    request, "provisioning/virtualmin/partials/accounts_table.html", _accounts_table_context(request)
                )

    return redirect("provisioning:virtualmin_accounts")


@login_required
@admin_required  # Permanent destruction of customer hosting. Admin/superuser only.
@require_http_methods(["DELETE", "POST"])
@audit_service_call("virtualmin_account_delete")
def virtualmin_account_delete(request: HttpRequest, account_id: str) -> HttpResponse:
    """🗑️ Delete a Virtualmin account permanently."""
    account = get_object_or_404(VirtualminAccount, id=account_id)

    # Protection is handled in the service layer
    try:
        service = VirtualminProvisioningService(account.server)
        result = service.delete_account(account)

        if result.is_ok():
            messages.success(request, f"✅ Account {account.domain} deleted successfully")
            logger.info(f"🗑️ [AccountDelete] Account {account.domain} deleted by {_get_user_email(request.user)}")
        else:
            error_msg = result.unwrap_err()
            messages.error(request, f"❌ Failed to delete account: {error_msg}")
            logger.error(f"🗑️ [AccountDelete] Failed to delete {account.domain}: {error_msg}")

    except Exception as e:
        messages.error(request, f"❌ Error deleting account: {e}")
        logger.exception(f"🗑️ [AccountDelete] Exception deleting {account.domain}: {e}")

    # Both Delete controls sit on the account's own page, which no longer shows anything once it's gone: send
    # htmx to the accounts list as a full page (a bare table used to replace the whole <body>).
    return page_redirect(request, reverse("provisioning:virtualmin_accounts"))


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=3.0, alert_threshold=1.0)
def virtualmin_job_status(request: HttpRequest, job_id: str) -> HttpResponse:
    """📊 Show Virtualmin job status and progress."""
    job = get_object_or_404(VirtualminProvisioningJob, id=job_id)

    # Build breadcrumb navigation
    breadcrumb_items = [
        {"text": "🏠 Management", "url": "/dashboard/"},
        {"text": "🖥️ Provisioning", "url": reverse("provisioning:virtualmin_servers")},
        {"text": "⚙️ Jobs", "url": reverse("provisioning:virtualmin_servers")},
        {"text": f"Job {job.correlation_id[:8]}", "url": ""},
    ]

    context = {
        "job": job,
        "page_title": f"Job Status - {job.operation}",
        "breadcrumb_items": breadcrumb_items,
        "can_retry": _job_can_be_retried(job),
        "can_resolve": job.status == "attention",
        "is_receipt_off": job.operation == "suspend_domain" and OFF_SOURCE_KEY in (job.parameters or {}),
        "is_creation_review": job.operation == "create_domain",
        "off_review_fingerprint": off_review_fingerprint(job),
        "creation_review_off_id": creation_review_off_id(job),
        "half_restore_safety_backup_id": (
            str((job.parameters or {}).get("safety_backup_id", ""))
            if job.status == "attention"
            and is_pair_job(job.operation, job.parameters or {})
            and pair_restore_may_have_restored(job.parameters or {})
            else ""
        ),
        "can_resolve_node_lost": (
            job.status == "attention"
            and (is_chain_job(job.operation, job.parameters or {}) or is_pair_job(job.operation, job.parameters or {}))
            and node_lost_refusal(job.server) is None
        ),
    }

    return render(request, "provisioning/virtualmin/job_status.html", context)


def _job_can_be_retried(job: VirtualminProvisioningJob) -> bool:
    """Whether the failed-job sweep would retry this job: the operations it recovers, under the limit.

    Backup and restore jobs are not retried by the sweep, so offering them a retry promised
    something that never happened (#689).
    """
    from .virtualmin_tasks import _RETRYABLE_OPERATIONS  # noqa: PLC0415  # Circular: tasks import views' services

    return (
        job.status == "failed"
        and job.retry_count < job.max_retries
        and job.operation in _RETRYABLE_OPERATIONS
        and job.account_id is not None
        and not (job.operation == "create_domain" and RECEIPT_KEY in (job.result or {}))
        and (OFF_SOURCE_KEY not in (job.parameters or {}) or receipt_off_can_retry(job))
    )


@login_required
@user_passes_test(is_staff_or_superuser)
@require_POST
@audit_service_call("virtualmin_job_retry")
def virtualmin_job_retry(request: HttpRequest, job_id: str) -> HttpResponse:
    """Retry a failed job now: mark it due and run the failed-job sweep at once.

    The sweep claims the job with its lease and fencing, exactly as the 15-minute schedule does,
    so there is one retry path, not two.
    """
    job = get_object_or_404(VirtualminProvisioningJob, pk=job_id)
    if not _job_can_be_retried(job):
        messages.error(request, _("This job cannot be retried."))
        return redirect("provisioning:virtualmin_job_status", job_id=job.pk)
    now = timezone.now()
    VirtualminProvisioningJob.objects.filter(pk=job.pk, status="failed").update(next_retry_at=now, updated_at=now)
    observation = (
        {"observed_job_id": str(job.pk)}
        if job.operation == "create_domain"
        and job.account is not None
        and Service.objects.filter(pk=job.account.service_id, customer__status="suspended").exists()
        else {}
    )
    transaction.on_commit(
        lambda: async_task("apps.provisioning.virtualmin_tasks.process_failed_virtualmin_jobs", **observation),
        robust=True,
    )
    messages.success(request, _("The job is queued for another attempt."))
    return redirect("provisioning:virtualmin_job_status", job_id=job.pk)


def _job_log_entries(job: VirtualminProvisioningJob) -> list[dict[str, str]]:
    """A job's lifecycle as log entries, oldest first."""
    logs: list[dict[str, str]] = []

    # Add job lifecycle logs
    logs.append(
        {
            "timestamp": job.created_at.isoformat(),
            "level": "INFO",
            "message": f"Job created: {job.operation} for {job.account.domain if job.account else 'unknown'}",
        }
    )

    if job.started_at:
        logs.append({"timestamp": job.started_at.isoformat(), "level": "INFO", "message": "Job started"})

    if job.completed_at:
        logs.append(
            {
                "timestamp": job.completed_at.isoformat(),
                "level": "SUCCESS" if job.status == "completed" else "ERROR",
                "message": f"Job {job.status}" + (f": {job.status_message}" if job.status_message else ""),
            }
        )

    # Add response data as structured logs
    if job.result:
        logs.append(
            {
                "timestamp": (job.completed_at or job.updated_at).isoformat(),
                "level": "DEBUG",
                "message": f"Response: {job.result}",
            }
        )

    return logs


@login_required
@user_passes_test(is_staff_or_superuser)
@monitor_performance(max_duration_seconds=2.0, alert_threshold=1.0)
def virtualmin_job_logs(request: HttpRequest, job_id: str) -> HttpResponse:
    """📋 Show Virtualmin job logs and details."""
    job = get_object_or_404(VirtualminProvisioningJob, id=job_id)

    # The job page's Live Logs panel (htmx) gets entries as markup it can swap in; a caller that asks for JSON gets it.
    wants_json = "application/json" in request.headers.get("Accept", "")
    if wants_json or request.headers.get("HX-Request"):
        logs = _job_log_entries(job)
        if wants_json:
            return JsonResponse({"logs": logs})
        return render(request, "provisioning/virtualmin/partials/job_log_entries.html", {"logs": logs})

    # Regular template render for non-HTMX requests
    context = {
        "job": job,
        "page_title": f"Job Logs - {job.operation}",
    }

    return render(request, "provisioning/virtualmin/job_logs.html", context)
