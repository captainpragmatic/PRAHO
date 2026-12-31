"""A customer undoes a cancellation they scheduled for the end of the paid period (#787)."""

from __future__ import annotations

import logging

from django.http import HttpResponse
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response

from apps.api.secure_auth import BILLING_ROLES, require_customer_role_in
from apps.api.step_up import session_ended_while_waiting, step_up_refusal
from apps.billing.subscription_service import SubscriptionService
from apps.common.utils import operator_local_date
from apps.customers.models import Customer
from apps.provisioning.service_models import Service
from apps.users import portal_sessions
from apps.users.models import User

logger = logging.getLogger(__name__)


@api_view(["POST"])
@authentication_classes([])  # No DRF authentication - HMAC handled by middleware + secure_auth
@permission_classes([AllowAny])  # HMAC auth handled by secure_auth
@require_customer_role_in(*BILLING_ROLES)
def undo_service_cancellation_api(request: Request, customer: Customer, service_id: int) -> Response | HttpResponse:
    """POST /api/services/<service_id>/cancellation/undo/

    Owners and billing members only, after a recent identity check (the service renews and charges again).
    Only a cancellation scheduled for the end of a paid period that has not ended can be undone; an
    immediate cancellation, an expired period or a cancelled subscription is refused.
    """
    if not Service.objects.filter(pk=service_id, customer=customer).exists():
        return Response({"success": False, "error": "Service not found or access denied"}, status=404)
    refusal = step_up_refusal(request)
    if refusal is not None:
        return refusal
    user = User.objects.filter(pk=request.data.get("user_id"), is_active=True).first()
    if user is None:
        return Response({"success": False, "error": "Unknown requester"}, status=403)
    lapsed: list[Response | HttpResponse] = []

    def still_confirmed() -> bool:
        # Under the undo's locks: the window above was read before it waited on them (ADR-0017 section 7).
        refusal = (
            portal_sessions.session_refused()
            if session_ended_while_waiting(request, user)
            else step_up_refusal(request)
        )
        if refusal is not None:
            lapsed.append(refusal)
        return refusal is None

    result = SubscriptionService.undo_scheduled_cancellation(
        customer_id=customer.pk, service_id=service_id, user=user, still_confirmed=still_confirmed
    )
    if lapsed:
        return lapsed[0]
    if result.is_err():
        logger.info("⚠️ [Services API] Undo of a scheduled cancellation refused for service %s", service_id)
        return Response({"success": False, "error": result.unwrap_err()}, status=409)
    subscription = result.unwrap()
    logger.info("✅ [Services API] Scheduled cancellation undone for service %s", service_id)
    return Response(
        {
            "success": True,
            "data": {"renews_on": operator_local_date(subscription.current_period_end).isoformat()},
        }
    )
