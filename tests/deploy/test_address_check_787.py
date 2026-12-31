"""The File access address check at the edge (#787, plan "Commit 7").

Two names, one A-only and one AAAA-only, answer `GET /` with the caller's address as the edge saw it. They are
deployment config, empty by default, in every topology that serves the portal: the native template renders the sites
only when set; the Compose Caddyfiles always carry the block, and unset names drop out of its address list, leaving an
HTTP name that never resolves. On staging the native sites are operator-only, as the portal is.

Structural checks run everywhere; the container checks run with `-m docker`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, StrictUndefined

from tests.deploy import test_caddy_routing as routing
from tests.deploy.test_caddy_routing import docker_daemon  # noqa: F401 -- the shared fixture: daemon and image

V4, V6 = "v4.native.test", "v6.native.test"
NAMES = {"PRAHO_ADDRESS_IPV4_DOMAIN": V4, "PRAHO_ADDRESS_IPV6_DOMAIN": V6}
COMPOSE_CONFIGS = ("combined", "portal")
ADDRESS_SITE = ("http://address-check.invalid", "{$PRAHO_ADDRESS_IPV4_DOMAIN}", "{$PRAHO_ADDRESS_IPV6_DOMAIN}")
# Caddyfiles that serve a portal site: the Caddy that mounts one needs the names.
PORTAL_CADDYFILES = {"./caddy/Caddyfile", "./caddy/Caddyfile.portal"}


def _compose_config(name: str, names: dict[str, str]) -> str:
    """A Compose Caddyfile with its env placeholders filled in as Caddy would, the names included."""
    values = {"PORTAL_DOMAIN": routing.PORTAL_HOST, "PLATFORM_DOMAIN": routing.PLATFORM_HOST, **names}

    def expand(match: re.Match[str]) -> str:
        key, _, default = match.group(1).partition(":")
        return values.get(key, default)

    return re.sub(r"{\$([^}]+)}", expand, routing._read(routing.CONFIGS[name]))


def _native_config(praho_env: str, names: dict[str, str], allowed: list[str] | None = None) -> str:
    """The native template as the routing tests render it, plus the deployed address names."""
    context: dict[str, object] = {
        "deployed_env": {
            "PORTAL_DOMAIN": routing.PORTAL_HOST,
            "PLATFORM_DOMAIN": routing.PLATFORM_HOST,
            "ACME_EMAIL": "admin@example.test",
            **names,
        },
        "hsts_policy": "max-age=31536000; includeSubDomains",
        "praho_env": praho_env,
        "portal_domain": routing.PORTAL_HOST,
        "platform_domain": routing.PLATFORM_HOST,
        "acme_email": "admin@example.test",
        "project_root": "/srv",
        "portal_port": 8701,
        "platform_port": 8700,
        "deploy_portal": True,
        "deploy_platform": True,
        "ansible_default_ipv4": {"address": "192.0.2.10"},
    }
    if allowed is not None:
        context["platform_allowed_ips"] = allowed
    env = Environment(undefined=StrictUndefined, autoescape=False)  # noqa: S701 -- Caddy configuration, not HTML.
    return env.from_string(routing._read(routing.CONFIGS["native"])).render(**context)


def _address_route(site: routing.Directive) -> list[routing.Directive]:
    return routing._one(site.children, "route").children


def _assert_answers_only_the_address(route: list[routing.Directive]) -> None:
    headers = routing._one(route, "header").children
    routing._one(headers, "Cache-Control", "no-store")
    routing._one(headers, "Access-Control-Allow-Origin", f"https://{routing.PORTAL_HOST}")
    routing._one(headers, "-Set-Cookie")
    for matcher, header in (
        ("@forwarded", "Forwarded"),
        ("@xff", "X-Forwarded-For"),
        ("@xreal", "X-Real-IP"),
        ("@proto", "X-Forwarded-Proto"),
    ):
        routing._one(route, matcher, "header", header, "*")
        routing._one(route, "respond", matcher, "Forwarding headers are not accepted", "400")
    address = routing._one(route, "@address").children
    routing._one(address, "method", "GET")
    routing._one(address, "path", "/")
    answer = routing._one(route, "respond", "@address", "{remote_host}", "200")
    fallback = routing._one(route, "respond", "Not found", "404")
    assert route.index(answer) < route.index(fallback)
    assert not routing._proxy_targets(route)  # never reaches Django


@pytest.mark.parametrize("name", COMPOSE_CONFIGS)
def test_compose_caddyfiles_carry_the_address_site_with_the_native_contract(name: str) -> None:
    routing._one(routing._parse(routing._read(routing.CONFIGS[name])), *ADDRESS_SITE)
    configured = routing._parse(_compose_config(name, NAMES))
    _assert_answers_only_the_address(_address_route(routing._one(configured, "http://address-check.invalid", V4, V6)))
    # Unset names leave only the never-resolving HTTP name: nothing to certify, nothing that answers.
    unset = routing._parse(_compose_config(name, {}))
    assert routing._one(unset, "http://address-check.invalid")


@pytest.mark.parametrize("praho_env", ["prod", "staging"])
def test_native_address_sites_render_only_when_set_and_are_operator_only_on_staging(praho_env: str) -> None:
    unset = routing._parse(_native_config(praho_env, {}))
    assert not [site for site in unset if site.words in {(V4,), (V6,)}]
    allowed = ["198.51.100.10/32"]
    sites = routing._parse(_native_config(praho_env, NAMES, allowed))
    portal_route = routing._one(routing._one(sites, routing.PORTAL_HOST).children, "route").children
    for name in (V4, V6):
        route = _address_route(routing._one(sites, name))
        _assert_answers_only_the_address(route)
        denied = [node for node in route if node.words[:1] == ("@staging_denied",)]
        if praho_env == "staging":
            # The portal site's matcher and answer, first in the route.
            (matcher,) = denied
            assert matcher.words == routing._one(portal_route, *matcher.words).words
            assert route.index(matcher) == 0
            routing._one(route, "respond", "@staging_denied", "Access denied", "403")
            assert "198.51.100.10/32" in matcher.words
        else:
            assert not denied


def _environment(service: dict[str, object]) -> dict[str, str]:
    raw = service.get("environment") or []
    assert isinstance(raw, list)
    return dict(str(item).split("=", 1) for item in raw)


def _serves_portal(service: dict[str, object]) -> bool:
    image = str(service.get("image", ""))
    if "praho-portal" in image:
        return True
    mounts = [str(volume).split(":", 1)[0] for volume in service.get("volumes") or [] if isinstance(volume, str)]
    return image.startswith("caddy") and any(mount in PORTAL_CADDYFILES for mount in mounts)


@pytest.mark.parametrize("path", sorted(Path(routing.ROOT, "deploy").glob("docker-compose*.yml")), ids=lambda p: p.name)
def test_every_compose_portal_and_its_caddy_forward_both_names(path: Path) -> None:
    services = (yaml.safe_load(path.read_text()) or {}).get("services") or {}
    for name, service in services.items():
        if not isinstance(service, dict) or not _serves_portal(service):
            continue
        env = _environment(service)
        assert "PORTAL_DOMAIN" in env, (path.name, name)
        for key in NAMES:
            # Empty by default: unset means manual entry, never a made-up name.
            assert env.get(key) == f"${{{key}:-}}", (path.name, name, key)


@pytest.mark.parametrize("environment", ["dev", "prod", "staging"])
def test_every_env_example_with_a_portal_domain_names_both_empty(environment: str) -> None:
    values = dict(
        line.split("=", 1)
        for line in routing._read(f".env.example.{environment}").splitlines()
        if line and not line.startswith("#") and "=" in line
    )
    assert "PORTAL_DOMAIN" in values
    for key in NAMES:
        assert values.get(key) == "", (environment, key)


def test_the_native_portal_runtime_env_carries_both_names() -> None:
    """The native portal reads only the filtered .portal.env: both names must pass the filter, or detection is off."""
    tasks = yaml.safe_load(routing._read("deploy/ansible/roles/praho-native/tasks/portal.yml"))
    (task,) = [task for task in tasks if task.get("name") == "Set Portal Django environment"]
    passthrough = task["vars"]["praho_passthrough"]
    # What `deployed_env | dict2items | selectattr('key', 'in', praho_passthrough) | items2dict` keeps.
    deployed = {**NAMES, "PRAHO_DB_PASSWORD": "never forwarded"}
    assert {key: value for key, value in deployed.items() if key in passthrough} == NAMES
    source = routing._read("deploy/scripts/native_env.py")
    for key in NAMES:
        assert f'"{key}"' in source


# ---------------------------------------------------------------------------------------------------------------
# Real Caddy


@pytest.mark.docker
@pytest.mark.usefixtures("docker_daemon")
@pytest.mark.parametrize("name", COMPOSE_CONFIGS)
def test_official_caddy_validates_the_compose_configs_with_the_names_set(name: str) -> None:
    source = _compose_config(name, NAMES)
    routing._docker_ok(
        "run",
        "--rm",
        "-i",
        "--tmpfs",
        "/var/log/caddy",
        routing.IMAGE,
        "caddy",
        "validate",
        "--adapter",
        "caddyfile",
        "--config",
        "/dev/stdin",
        source=source,
    )


def _wget(  # noqa: PLR0913 -- one request, spelled out
    peer: str, edge: str, host: str, *, method: str = "GET", path: str = "/", headers: tuple[str, ...] = ()
) -> tuple[int, str, str]:
    args = ["exec", peer, "wget", "-S", "-O", "-", "-T", "5", "--header", f"Host: {host}"]
    for header in headers:
        args.extend(("--header", header))
    if method == "POST":
        args.append("--post-data=probe")
    result = routing._docker(*args, f"http://{edge}{path}")
    statuses = re.findall(r"HTTP/1\.[01] (\d+)", result.stderr)
    assert statuses, result.stdout + result.stderr
    return int(statuses[-1]), result.stdout.strip(), result.stderr


def _peer_address(peer: str) -> str:
    networks = json.loads(routing._docker_ok("inspect", peer))[0]["NetworkSettings"]["Networks"]
    (network,) = networks.values()
    return str(network["IPAddress"])


@pytest.fixture
def with_names(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The routing harness's edge, with the address names set and their sites served over HTTP."""
    original_fixture = routing._http_fixture

    def config(
        name: str, allowed: list[str] | None = None, hsts_policy: str | None = None, praho_env: str = "prod"
    ) -> str:
        if name == "native":
            return _native_config(praho_env, NAMES, allowed)
        return _compose_config(name, NAMES)

    def fixture(source: str) -> str:
        source = original_fixture(source)
        source = source.replace(f"http://address-check.invalid {V4} {V6} {{", f"http://{V4} http://{V6} {{")
        for name in (V4, V6):
            source = source.replace(f"\n{name} {{", f"\nhttp://{name} {{")
        return source

    monkeypatch.setattr(routing, "_config", config)
    monkeypatch.setattr(routing, "_http_fixture", fixture)
    yield


@pytest.mark.docker
@pytest.mark.usefixtures("docker_daemon")
@pytest.mark.parametrize("name", [*COMPOSE_CONFIGS, "native"])
def test_live_address_check_answers_the_callers_address_and_nothing_else(
    name: str, tmp_path: Path, with_names: None
) -> None:
    with routing._running_edge(name, tmp_path) as (edge, peer, _published):
        caller = _peer_address(peer)
        for host in (V4, V6):
            status, body, raw = _wget(peer, edge, host)
            assert (status, body) == (200, caller), (host, raw)
            assert "Cache-Control: no-store" in raw
            # The site sets HSTS twice, like every site (immediate and deferred); a browser gets one header.
            assert raw.count("Strict-Transport-Security:") == 1, raw
            assert f"Access-Control-Allow-Origin: https://{routing.PORTAL_HOST}" in raw
            assert "Set-Cookie" not in raw
        # A spoofed forwarding header is refused, never echoed.
        for header in ("X-Forwarded-For: 203.0.113.9", "X-Real-IP: 203.0.113.9", "Forwarded: for=203.0.113.9"):
            status, body, _ = _wget(peer, edge, V4, headers=(header,))
            assert status == 400, header
            assert "203.0.113.9" not in body
        assert _wget(peer, edge, V4, method="POST")[0] == 404
        assert _wget(peer, edge, V4, path="/admin/")[0] == 404


@pytest.mark.docker
@pytest.mark.usefixtures("docker_daemon")
def test_live_staging_address_check_is_operator_only(tmp_path: Path, with_names: None) -> None:
    with routing._running_edge("native", tmp_path, praho_env="staging", allowed=["198.51.100.10/32"]) as (
        edge,
        peer,
        _,
    ):
        status, body, _raw = _wget(peer, edge, V4)
        assert status == 403  # wget prints no body for an error status
        assert _peer_address(peer) not in body
