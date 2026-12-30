# ===============================================================================
# CUSTOMER SERVICES URLS - PORTAL SERVICE 🔧
# ===============================================================================

from django.urls import path

from . import dns_views, files_views, plan_changes, views

app_name = "services"

urlpatterns = [
    # Main service views
    path("", views.service_list, name="list"),
    path("search/", views.service_search_api, name="search_api"),
    path("<int:service_id>/", views.service_detail, name="detail"),
    path("<int:service_id>/change-plan/", plan_changes.plan_change_index, name="change_plan"),
    path("<int:service_id>/change-plan/<uuid:change_id>/", plan_changes.plan_change_detail, name="plan_change_detail"),
    path(
        "<int:service_id>/change-plan/<uuid:change_id>/<str:action>/",
        plan_changes.plan_change_action,
        name="plan_change_action",
    ),
    path("<int:service_id>/dns/", dns_views.service_dns, name="dns"),
    # File access (#787): the section body, the password, and who may connect
    path("<int:service_id>/files/", files_views.files_section, name="files_section"),
    path("<int:service_id>/files/password/", files_views.files_password, name="files_password"),
    path(
        "<int:service_id>/files/networks/add/",
        files_views.files_network,
        {"operation": "add"},
        name="files_network_add",
    ),
    path(
        "<int:service_id>/files/networks/<uuid:entry_id>/extend/",
        files_views.files_network,
        {"operation": "extend"},
        name="files_network_extend",
    ),
    path(
        "<int:service_id>/files/networks/<uuid:entry_id>/remove/",
        files_views.files_network,
        {"operation": "remove"},
        name="files_network_remove",
    ),
    path("plans/", views.service_plans, name="plans"),
    # Service management
    path("<int:service_id>/request-action/", views.service_request_action, name="request_action"),
    path("<int:service_id>/cancellation/undo/", views.service_cancellation_undo, name="cancellation_undo"),
    # HTMX endpoints
    path("<int:service_id>/usage/", views.service_usage, name="usage"),
    path("<int:service_id>/maintenance/", views.service_maintenance, name="maintenance"),
    # Dashboard widget
    path("widget/", views.services_dashboard_widget, name="dashboard_widget"),
]
