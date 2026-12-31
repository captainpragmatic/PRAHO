"""The service page's File access section (#787, plan "Commit 7", D-1, D-2).

Owners and technical members only, never in a customer view: for anyone else the page renders the section's message
on the server and makes no call. The section body is its own partial, so a refusal from Platform degrades this
section only, never the page.

Showing the password and allowing an address need an identity check made on the confirm page. When Platform asks for
it, the view stores a one-shot intent (`step_up_intents`) and names the page to come back to; only the matching
confirm arms it, and only a return carrying that attempt uses it. The password is only ever in the reveal partial's
response, never in the service page.

Address detection: the browser asks the two address names who it is (Caddy answers with the caller's address). The
exact addresses go to Platform, which says whether an allowed network covers them; the suggestion to allow is the
address itself for IPv4 and its /64 for IPv6.
"""

from __future__ import annotations

import ipaddress
import logging
from http import HTTPStatus
from typing import Any
from urllib.parse import urlencode

from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.cache import patch_cache_control
from django.utils.translation import gettext as _
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_GET, require_POST

from apps.api_client.services import PlatformAPIError, StepUpRequiredError
from apps.common import request_context
from apps.common.address_names import detection_names
from apps.common.decorators import _get_user_role_for_customer

from . import step_up_intents
from .services import services_api
from .views import _get_session_identity

logger = logging.getLogger(__name__)

TECH_ROLES = frozenset({"owner", "tech"})
MAX_FILE_POLLS = 24  # about two minutes at one poll every five seconds
POLLING_STATES = frozenset({"pending", "applying", "retrying", "setting_up", "revoking"})
MAX_CLIENT_ADDRESSES = step_up_intents.MAX_ADDRESSES
MAX_ADDRESS_TEXT = 64
IPV6_SUGGESTED_PREFIX = 64

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _public_address(raw: object) -> Address | None:
    """A public address (or a network's first address); an IPv4-mapped IPv6 address is its IPv4 address."""
    if not isinstance(raw, str) or len(raw) > MAX_ADDRESS_TEXT:
        return None
    text = raw.strip()
    try:
        address: Address = (
            ipaddress.ip_network(text, strict=False).network_address if "/" in text else ipaddress.ip_address(text)
        )
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address if address.is_global else None


def canonical_client_address(raw: object) -> str | None:
    """The exact public address the browser reported, in canonical form, or None."""
    address = _public_address(raw)
    return None if address is None else str(address)


def suggested_network(raw: object) -> str | None:
    """What the section offers to allow for an address: IPv4 as is, IPv6 as its /64."""
    address = _public_address(raw)
    if address is None:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        return str(ipaddress.ip_network(f"{address}/{IPV6_SUGGESTED_PREFIX}", strict=False))
    return str(address)


def _client_addresses(values: list[str]) -> list[str]:
    found: list[str] = []
    for value in values[:MAX_CLIENT_ADDRESSES]:
        canonical = canonical_client_address(value)
        if canonical is not None and canonical not in found:
            found.append(canonical)
    return found


def section_url(service_id: int, **query: str | list[str]) -> str:
    base = reverse("services:files_section", kwargs={"service_id": service_id})
    filled = {key: value for key, value in query.items() if value}
    return f"{base}?{urlencode(filled, doseq=True)}" if filled else base


def page_mode(request: HttpRequest, role: str | None) -> str:
    """What the service page renders for the section on the server: load it, or say why not, with no call."""
    if request.session.get("customer_view"):
        return "customer_view"
    return "load" if role in TECH_ROLES else "ask_owner"


def _no_store(response: HttpResponse) -> HttpResponse:
    patch_cache_control(response, no_store=True, private=True)
    return response


def _message(request: HttpRequest, text: str, *, show: int | None = None) -> HttpResponse:
    """The section's own line, always 200: HTMX swaps nothing else.

    A poll selects the networks panel from the answer, so a refusal during one comes wrapped in it. A refusal of Show
    keeps a Show button beside the message (`show` is the service id), never replaying the consumed attempt.
    """
    context = {
        "text": text,
        "poll": request.method == "GET" and request.GET.get("poll", "") != "",
        "service_id": show,
    }
    return _no_store(render(request, "services/partials/file_access_message.html", context))


def _gate(request: HttpRequest) -> tuple[int, int] | HttpResponse:
    """The caller's identity when the section may call Platform, else the section's own message."""
    customer_id, user_id = _get_session_identity(request)
    if not customer_id or not user_id:
        return _message(request, _("Sign in again to see file access."))
    if request.session.get("customer_view"):
        return _message(request, _("File access isn't available in a customer view."))
    try:
        role = _get_user_role_for_customer(request, str(customer_id))
    except PlatformAPIError:
        return _message(request, _("File access can't be loaded right now. Try again in a moment."))
    if role not in TECH_ROLES:
        return _message(request, _("Ask an account owner for access."))
    return customer_id, user_id


def _platform_message(error: PlatformAPIError) -> str:
    by_status = {
        HTTPStatus.FORBIDDEN: _("Ask an account owner for access."),
        HTTPStatus.NOT_FOUND: _("This service has no file access."),
    }
    if error.status_code in by_status:
        return by_status[HTTPStatus(error.status_code)]
    if error.is_rate_limited:
        return _("Too many requests. Try again in a minute.")
    code = (error.response_data or {}).get("error") if isinstance(error.response_data, dict) else None
    by_code = {
        "not_ready": _("File access is still being set up. Try again in a few minutes."),
        # Setting up starts with the first allowed address: until there is one, waiting never helps.
        "allow_address_first": _("Allow an address first. File access is set up after you allow one."),
        "unavailable": _("The password isn't available right now. Contact support if this continues."),
    }
    if isinstance(code, str) and code in by_code:
        return by_code[code]
    if isinstance(code, str) and code and error.status_code == HTTPStatus.CONFLICT:
        return code  # Platform's own refusal, such as "This network is already allowed"
    return _("File access can't be loaded right now. Try again in a moment.")


def _access_reason(access: str) -> str:
    return {
        "unsupported": _("File access isn't available on this server."),
        "inactive": _("File access is off while the service is suspended."),
        "held": _("File access is paused while we check this site. Try again later."),
        "moving": _("File access can't be changed right now. Try again when the move finishes."),
        "disabled": _("File access is off while hosting is turned off for this site."),
    }.get(access, "")


def _apply_message(state: str) -> str:
    return {
        "applied": _("Your addresses can connect now."),
        "pending": _("Applying your change. This usually takes under a minute."),
        "applying": _("Applying your change. This usually takes under a minute."),
        "retrying": _("The server didn't confirm the change yet. We retry every few minutes."),
        "setting_up": _("Setting up file access for this site. This can take a few minutes."),
        "revoking": _("Removing access. This usually takes under a minute."),
        "listener_failed": _("The file server isn't answering. We're on it."),
        "omitted": _("The server didn't accept this site's file access. Contact support."),
    }.get(state, "")


def _connection_rows(files: dict[str, Any]) -> list[dict[str, Any]]:
    fingerprint = files.get("fingerprint")
    return [
        {"label": _("Server"), "value": files.get("host", ""), "mono": True, "copyable": True},
        {"label": _("Port"), "value": str(files.get("port", "")), "mono": True, "copyable": True},
        {"label": _("Username"), "value": files.get("username", ""), "mono": True, "copyable": True},
        {
            "label": _("Server key fingerprint"),
            "value": fingerprint or _("Not known yet"),
            "mono": bool(fingerprint),
            "copyable": bool(fingerprint),
        },
    ]


def _render_section(  # noqa: PLR0913 -- the section's whole state
    request: HttpRequest,
    customer_id: int,
    user_id: int,
    service_id: int,
    *,
    addresses: list[str],
    notice: str = "",
    attempt: str = "",
    allow: dict[str, Any] | None = None,
    after_write: bool = False,
) -> HttpResponse:
    try:
        files = services_api.get_service_files(customer_id, user_id, service_id, addresses)
    except PlatformAPIError as error:
        return _message(request, _platform_message(error))
    try:
        poll = min(MAX_FILE_POLLS, max(0, int(request.GET.get("poll", "0"))))
    except ValueError:
        poll = 0
    apply_state = str((files.get("apply") or {}).get("state") or "")
    polling = apply_state in POLLING_STATES
    # The reveal runs only for the return that carries the armed attempt: a reload or a plain link never does.
    reveal = step_up_intents.armed(request, service_id, "reveal") if attempt else None
    reveal_attempt = str(reveal["attempt"]) if reveal and reveal["attempt"] == attempt else ""
    raw_covered = files.get("covered")
    covered: dict[str, Any] = raw_covered if isinstance(raw_covered, dict) else {}
    detected: list[dict[str, Any]] = [
        {
            "address": address,
            "network": suggested_network(address) or address,
            "covered": bool(covered.get(address)),
            "ipv6": ":" in address,
            "html_id": f"file-access-address-{index}",
        }
        for index, address in enumerate(addresses, start=1)
    ]
    names = detection_names()
    context: dict[str, Any] = {
        "service_id": service_id,
        "files": files,
        "connection_rows": _connection_rows(files),
        "access_reason": _access_reason(str(files.get("access") or "")),
        "available": files.get("access") == "available",
        "apply_message": _apply_message(apply_state),
        "polling": polling and poll < MAX_FILE_POLLS,
        "polling_stopped": polling and poll >= MAX_FILE_POLLS,
        "poll_url": section_url(service_id, poll=str(poll + 1), client_address=addresses),
        "addresses": addresses,
        "detected": detected,
        # An IPv6 suggestion is the whole /64: the section says so wherever it offers one.
        "ipv6_offered": any(row["ipv6"] and not row["covered"] for row in detected),
        # Back from the identity check: what the customer asked for, shown again, nothing added by itself.
        "allow_ticked": list(allow.get("addresses") or [])
        if allow is not None
        else [row["network"] for row in detected if not row["covered"]],
        # Open when the customer asked for it or when this browser's address is not allowed yet.
        "allow_open": allow is not None or any(not row["covered"] for row in detected),
        "typed_network": str(allow.get("typed") or "") if allow is not None else "",
        "typed_label": str(allow.get("label") or "") if allow is not None else "",
        "revoking": apply_state == "revoking",
        "reveal_attempt": reveal_attempt,
        # Only for an account that can take a new address, and never over what the customer is looking at: a return
        # being completed, or the answer to a change they just made.
        "detect": files.get("access") == "available"
        and names is not None
        and not addresses
        and not attempt
        and not after_write
        and not request.GET.get("detected"),
        "detect_v4_url": f"https://{names[0]}/" if names else "",
        "detect_v6_url": f"https://{names[1]}/" if names else "",
        "detected_url": section_url(service_id, detected="1"),
        "notice": notice,
    }
    return _no_store(render(request, "services/partials/file_access.html", context))


@require_GET
def files_section(request: HttpRequest, service_id: int) -> HttpResponse:
    gate = _gate(request)
    if isinstance(gate, HttpResponse):
        return gate
    customer_id, user_id = gate
    attempt = str(request.GET.get("attempt") or "")[:64]
    addresses = _client_addresses(request.GET.getlist("client_address"))
    allow = step_up_intents.take(request, service_id, "allow", attempt) if attempt else None
    if allow is not None:
        addresses = addresses or _client_addresses(list(allow.get("client_addresses") or []))
    return _render_section(request, customer_id, user_id, service_id, addresses=addresses, attempt=attempt, allow=allow)


@require_POST
@csrf_protect
def files_password(request: HttpRequest, service_id: int) -> HttpResponse:
    gate = _gate(request)
    if isinstance(gate, HttpResponse):
        return gate
    customer_id, user_id = gate
    attempt = str(request.POST.get("attempt") or "")[:64]
    if attempt and step_up_intents.take(request, service_id, "reveal", attempt) is None:
        return _message(request, _("Click Show password to see it."), show=service_id)  # a stale return: nothing
    try:
        password = services_api.reveal_sftp_password(customer_id, user_id, service_id)
    except StepUpRequiredError:
        request_context.set_step_up_return(step_up_intents.remember(request, service_id, "reveal"))
        return _no_store(HttpResponse(status=HTTPStatus.NO_CONTENT))  # the middleware sends the browser to confirm
    except PlatformAPIError as error:
        return _message(request, _platform_message(error), show=service_id)
    logger.info(  # nosemgrep: python-logger-credential-disclosure — logs the service id, never the password
        "✅ [Files] SFTP password shown for service %s", service_id
    )
    return _no_store(render(request, "services/partials/file_access_password.html", {"password": password}))


def _requested_networks(request: HttpRequest) -> tuple[list[str], str]:
    """The ticked suggestions (canonical) and the typed network (Platform applies its own rule to it)."""
    ticked: list[str] = []
    for value in request.POST.getlist("address")[:MAX_CLIENT_ADDRESSES]:
        network = suggested_network(value)
        if network is not None and network not in ticked:
            ticked.append(network)
    return ticked, str(request.POST.get("network") or "").strip()[:MAX_ADDRESS_TEXT]


def _change(  # noqa: PLR0913 -- one Platform write
    customer_id: int, user_id: int, service_id: int, operation: str, entry_id: str, wanted: list[str], label: str
) -> list[str]:
    """Make the change; the refusals to show. A request for the identity check propagates."""
    refusals: list[str] = []
    if operation == "add":
        for network in wanted:
            try:
                services_api.add_sftp_network(customer_id, user_id, service_id, network, label)
            except StepUpRequiredError:
                raise
            except PlatformAPIError as error:
                refusals.append(f"{network}: {_platform_message(error)}")
    elif operation == "extend":
        services_api.extend_sftp_network(customer_id, user_id, service_id, entry_id)
    else:
        services_api.remove_sftp_network(customer_id, user_id, service_id, entry_id)
    return refusals


@require_POST
@csrf_protect
def files_network(request: HttpRequest, service_id: int, operation: str, entry_id: str | None = None) -> HttpResponse:
    gate = _gate(request)
    if isinstance(gate, HttpResponse):
        return gate
    customer_id, user_id = gate
    addresses = _client_addresses(request.POST.getlist("client_address"))
    ticked, typed = _requested_networks(request) if operation == "add" else ([], "")
    wanted = [*ticked, *([typed] if typed and typed not in ticked else [])]
    if operation == "add" and not wanted:
        return _render_section(
            request,
            customer_id,
            user_id,
            service_id,
            addresses=addresses,
            notice=_("Pick an address first."),
            after_write=True,
        )
    label = str(request.POST.get("label") or "").strip()[:100]
    try:
        refusals = _change(customer_id, user_id, service_id, operation, str(entry_id or ""), wanted, label)
    except StepUpRequiredError:
        if operation == "add":
            path = step_up_intents.remember(
                request, service_id, "allow", ticked, client_addresses=addresses, typed=typed, label=label
            )
        else:
            path = step_up_intents.return_path(service_id, "")
        request_context.set_step_up_return(path)
        return _no_store(HttpResponse(status=HTTPStatus.NO_CONTENT))  # the middleware sends the browser to confirm
    except PlatformAPIError as error:
        refusals = [_platform_message(error)]
    done = {
        "add": _("Allowed. The server applies it in a minute."),
        "extend": _("Kept for 90 days from today."),  # Platform counts from now, not from the current end
        "remove": _("Removed. The server confirms it shortly; until then this address may still connect."),
    }
    notice = " ".join(refusals) if refusals else done.get(operation, "")
    return _render_section(
        request, customer_id, user_id, service_id, addresses=addresses, notice=notice, after_write=True
    )
