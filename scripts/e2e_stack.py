#!/usr/bin/env python3
"""Owned, local E2E servers and a strict test runner. No background task workers."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from functools import partial
from pathlib import Path
from uuid import uuid4

import requests

ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "logs"
STATE = LOGS / "e2e-stack.json"
FIXTURES = LOGS / "e2e-fixtures.json"
SERVICES = {"platform": 8700, "portal": 8701}
# Server-side coverage data. The browser suite exercises the app inside the `runserver`
# subprocesses, so measuring the pytest process would report almost nothing - it drives a
# browser and imports no business code. Opt-in via E2E_COVERAGE=1, because coverage tracing
# slows every request and the 311 browser tests have timeouts; a default-on tracer would trade
# suite stability for a number.
COVERAGE_DIR = ROOT / "output" / "playwright" / "coverage"


def environment(service: str = "platform") -> dict[str, str]:
    # Intentionally do not inherit credentials/provider endpoints or load .env.
    allowed = (
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "VIRTUAL_ENV",
        "CSP_PROFILE",
        "CSP_REPORT_ONLY",
        "CSP_CANDIDATE_REPORT_ONLY",
        "EXPECTED_CSP_PROFILE",
    )
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    env.update(stripe_test_environment(service))
    env.update(
        DJANGO_SETTINGS_MODULE="config.settings.e2e",
        TESTING="1",
        PRAHO_SKIP_DOTENV="1",
        PYTHONUNBUFFERED="1",
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
        RATE_LIMITING_ENABLED="false",
        E2E_STRICT="1",
        PYTHONPATH=str(ROOT / "services/platform") if service == "platform" else "",
    )
    return env


STRIPE_KEY_PREFIXES = {
    "STRIPE_PUBLISHABLE_KEY": ("pk_test_",),
    "STRIPE_SECRET_KEY": ("sk_test_", "rk_test_"),
    "STRIPE_WEBHOOK_SECRET": ("whsec_",),
}


def stripe_test_environment(service: str) -> dict[str, str]:
    """Opt-in Stripe test mode (PRAHO_E2E_STRIPE=1, #206): the keys the operator exported in this shell.

    Never read from a file. Only the Platform server receives the keys; live keys are refused. Off by
    default, so the ordinary stack keeps carrying no provider credentials.
    """
    if os.environ.get("PRAHO_E2E_STRIPE") != "1":
        return {}
    env = {"PRAHO_E2E_STRIPE": "1"}
    for name, prefixes in STRIPE_KEY_PREFIXES.items():
        value = os.environ.get(name, "")
        if name == "STRIPE_WEBHOOK_SECRET" and not value:
            continue  # optional: the Payment Element check needs no webhook
        if not value.startswith(prefixes):
            raise RuntimeError(
                f"PRAHO_E2E_STRIPE=1 needs Stripe TEST keys exported in this shell: {name} must start with "
                f"{' or '.join(prefixes)}."
            )
        if service == "platform":
            env[name] = value
    return env


STRICT_CSP_PROFILES = ("phase2-target", "phase3-target")
CSP_CONTROL_URL = f"http://localhost:{SERVICES['portal']}/__e2e__/csp-violation/"


def parse_csp(header: str) -> dict[str, list[str]]:
    """A policy's directives and their sources; a directive named twice is refused.

    Directive names are matched case-insensitively, as browsers match them: an upper-case override
    must not slip past the checks below.
    """
    directives: dict[str, list[str]] = {}
    for part in header.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name, *sources = tokens
        name = name.lower()
        if name in directives:
            raise ValueError(f"Duplicate CSP directive {name!r} in {header!r}")
        directives[name] = sources
    return directives


def expected_script_sources(profile: str, nonce_source: str) -> list[str]:
    """The exact script-src a strict profile serves, in order."""
    sources = ["'self'", nonce_source]
    if profile == "phase2-target":
        sources.append("'unsafe-eval'")
    sources.append("https://js.stripe.com")
    return sources


def style_policy_problem(directives: dict[str, list[str]], nonce_source: str, header: str) -> str | None:
    """Why a policy's style directives allow inline styles, or None when they refuse them (#206).

    style-src must be exactly 'self' plus the request nonce (no 'unsafe-inline'; a missing style-src
    would hand styles to default-src without saying so), style-src-attr must be 'none', and a
    style-src-elem, which overrides style-src for elements, may only repeat style-src.
    """
    expected = ["'self'", nonce_source]
    if directives.get("style-src") != expected:
        return f"Expected style-src sources {expected!r}; received {directives.get('style-src')!r} in {header!r}"
    if directives.get("style-src-attr") != ["'none'"]:
        return f"Expected \"style-src-attr 'none'\"; received {header!r}"
    if "style-src-elem" in directives and directives["style-src-elem"] != expected:
        return f"style-src-elem {directives['style-src-elem']!r} reopens what style-src refuses in {header!r}"
    return None


def script_elem_problem(directives: dict[str, list[str]], header: str) -> str | None:
    """Why a script-src-elem reopens what script-src refuses, or None.

    script-src-elem overrides script-src for <script> elements, so a permissive one lets un-nonced inline
    scripts run while script-src looks strict; the browser oracle's script control is an attribute
    handler and would not notice. It may only repeat script-src exactly.
    """
    if "script-src-elem" in directives and directives["script-src-elem"] != directives.get("script-src"):
        return f"script-src-elem {directives['script-src-elem']!r} reopens what script-src refuses in {header!r}"
    return None


def _single_nonce(sources: list[str]) -> str | None:
    nonces = [source for source in sources if source.startswith("'nonce-") and source.endswith("'")]
    return nonces[0] if len(nonces) == 1 else None


def platform_policy_problem(header: str) -> str | None:
    """Why the Platform's enforced policy is not the strict one, or None when it is."""
    try:
        directives = parse_csp(header)
    except ValueError as exc:
        return str(exc)
    if directives.get("script-src-attr") != ["'none'"]:
        return f"Expected \"script-src-attr 'none'\"; received {header!r}"
    nonce = _single_nonce(directives.get("script-src", []))
    if nonce is None or directives["script-src"] != ["'self'", nonce]:
        return f"Expected script-src 'self' plus one request nonce; received {header!r}"
    return script_elem_problem(directives, header) or style_policy_problem(directives, nonce, header)


def strict_profile_problem(header: str, profile: str) -> str | None:
    """Why an enforced policy is not the given strict profile, or None when it is.

    The single definition of "serves this profile": the browser oracle gate and `csp-check` both use it,
    so the check can never accept a policy the gate rejects.
    """
    try:
        directives = parse_csp(header)
    except ValueError as exc:
        return str(exc)
    if directives.get("script-src-attr") != ["'none'"]:
        return f"Expected \"script-src-attr 'none'\"; received {header!r}"
    if "script-src" not in directives:
        return f"No script-src directive in {header!r}"
    sources = directives["script-src"]
    nonces = [source for source in sources if source.startswith("'nonce-") and source.endswith("'")]
    if len(nonces) != 1:
        return f"Expected exactly one request nonce in script-src; received {sources!r}"
    expected = expected_script_sources(profile, nonces[0])
    if sources != expected:
        return f"Expected script-src sources {expected!r}; received {sources!r}"
    return script_elem_problem(directives, header) or style_policy_problem(directives, nonces[0], header)


def csp_check(expected_profile: str) -> str:
    """Refuse a running stack that does not serve `expected_profile`, enforced, before any browser starts."""
    if expected_profile not in STRICT_CSP_PROFILES:
        raise RuntimeError(f"EXPECTED_CSP_PROFILE must be phase2-target or phase3-target; got {expected_profile!r}")
    restart = f"Run make stop-e2e, then make dev-e2e-csp-bg CSP_PROFILE={expected_profile}."
    try:
        response = requests.get(CSP_CONTROL_URL, timeout=10, allow_redirects=False)
    except requests.RequestException as exc:
        raise RuntimeError(
            f"No E2E stack answered at {CSP_CONTROL_URL} ({type(exc).__name__}). "
            f"Start one with make dev-e2e-csp-bg CSP_PROFILE={expected_profile}."
        ) from exc
    if response.status_code != 200:
        raise RuntimeError(f"{CSP_CONTROL_URL} returned HTTP {response.status_code}; is this the E2E stack? {restart}")
    if "Content-Security-Policy-Report-Only" in response.headers:
        raise RuntimeError(
            f"Running stack serves CSP in Report-Only mode; expected enforced {expected_profile}. {restart}"
        )
    header = response.headers.get("Content-Security-Policy")
    if not header:
        raise RuntimeError(f"Running stack sends no enforced Content-Security-Policy header. {restart}")
    problem = strict_profile_problem(header, expected_profile)
    if problem is not None:
        served = next(
            (p for p in STRICT_CSP_PROFILES if p != expected_profile and strict_profile_problem(header, p) is None),
            "an unrecognised policy",
        )
        raise RuntimeError(f"Running stack serves {served}; expected {expected_profile}. {problem}. {restart}")
    return expected_profile


def manage(service: str, *args: str, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "manage.py", *args],
        cwd=ROOT / "services" / service,
        env=environment(service),
        check=True,
        text=True,
        capture_output=capture,
    )


def require_free_ports() -> None:
    for port in SERVICES.values():
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError as exc:
                raise RuntimeError(
                    f"Port {port} is occupied. Stop its owner before make dev-e2e; no process was killed."
                ) from exc


def read_state() -> dict:
    if not STATE.exists():
        raise RuntimeError("No owned E2E stack found. Start make dev-e2e in another terminal.")
    state = json.loads(STATE.read_text())
    command = subprocess.run(
        ["ps", "-p", str(state["pid"]), "-o", "args="], capture_output=True, text=True, check=False
    )
    if str(Path(__file__).resolve()) not in command.stdout or state["instance"] not in command.stdout:
        raise RuntimeError("E2E supervisor is no longer running; the stored PID will not be used. Run make dev-e2e.")
    return state


def login(base: str, path: str, email: str, password: str, expected_path: str) -> requests.Session:
    session = requests.Session()
    response = session.get(base + path, timeout=10)
    response.raise_for_status()
    # A fresh session holds only this service's cookie: the Platform's has its own name locally (dev settings),
    # so it can't overwrite the Portal's `csrftoken` on localhost.
    token = session.cookies.get("platform_csrftoken") or session.cookies.get("csrftoken")
    if not token:
        raise RuntimeError(f"No CSRF cookie from {base + path}")
    response = session.post(
        base + path,
        data={"email": email, "password": password, "csrfmiddlewaretoken": token},
        headers={"Referer": base + path},
        timeout=20,
    )
    response.raise_for_status()
    if requests.utils.urlparse(response.url).path != expected_path:
        raise RuntimeError(f"E2E login failed for {email} at {base}; ended at {response.url}")
    # A second request proves that DB-backed sessions survive the login response.
    response = session.get(base + expected_path, timeout=20)
    response.raise_for_status()
    if requests.utils.urlparse(response.url).path != expected_path:
        raise RuntimeError(f"E2E session did not persist for {email}")
    return session


def check(*, during_startup: bool = False) -> dict:
    state = read_state()
    if not during_startup and not state.get("ready"):
        raise RuntimeError("E2E setup is still running. Wait for the ready message.")
    require_stack_source(state)
    for service in SERVICES:
        path = LOGS / f"{service}_e2e.log"
        if not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError(f"Required server log is missing or empty: {path}")
    fixtures = json.loads(manage("platform", "validate_e2e", capture=True).stdout)
    login("http://localhost:8700", "/auth/login/", "e2e-admin@test.local", "test123", "/dashboard/").close()
    for index, customer in enumerate(fixtures["customers"]):
        with login(
            "http://localhost:8701",
            "/login/",
            customer["email"],
            "test123" if index == 0 else "admin123",
            "/dashboard/",
        ) as session:
            response = session.get("http://localhost:8701/company/", timeout=20)
            response.raise_for_status()
            if customer["name"] not in response.text:
                raise RuntimeError(
                    f"Portal did not return the expected company through its signed API: {customer['email']}"
                )
    FIXTURES.write_text(json.dumps(fixtures, indent=2) + "\n")
    return state


def report_coverage() -> bool:
    """Combine and report what each SERVER executed, one dataset per service.

    Each server wrote to its own `COVERAGE_FILE` base, so `combine` globs only that service's
    per-process files and the two codebases never mix. Reporting runs with the service directory
    as the working directory because the root config's `source = ["apps", "config", "ui"]` is
    relative - the same relative names have to resolve to the same tree they were measured in.

    Returns whether every service produced usable data. This used to return None and every coverage
    subprocess ran with `check=False`, so a run that produced nothing printed a line and the target
    still passed - which is the whole point of the target failing to happen. The supervisor is a
    DETACHED process, so its own exit code is never observed; the `E2E coverage: OK` marker in
    `logs/e2e-supervisor.log` is the contract the Makefile checks instead.
    """
    ok = True
    for service in SERVICES:
        produced = sorted(COVERAGE_DIR.glob(f".coverage.{service}.*"))
        if not produced:
            print(f"E2E coverage: FAILED - no data for {service}. Did its server start under coverage?")
            ok = False
            continue
        service_dir = ROOT / "services" / service
        env = {
            **os.environ,
            "COVERAGE_RCFILE": str(ROOT / "pyproject.toml"),
            "COVERAGE_FILE": str(COVERAGE_DIR / f".coverage.{service}"),
        }
        run = partial(subprocess.run, cwd=service_dir, env=env, check=False)
        # `check=False` plus an unread return code is how a failed combine became a silent
        # half-measurement. Read every one of them - the first version of this fix read the two in
        # this loop and left `report`'s unread below, which is the same bug in the same function.
        for step in (
            ["combine", "--quiet"],
            ["xml", "-o", str(COVERAGE_DIR / f"coverage-e2e-{service}.xml")],
        ):
            completed = run([sys.executable, "-m", "coverage", *step])
            if completed.returncode != 0:
                print(f"E2E coverage: FAILED - `coverage {step[0]}` exited {completed.returncode} for {service}")
                ok = False
        summary = subprocess.run(
            [sys.executable, "-m", "coverage", "report"],
            cwd=service_dir,
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )
        if summary.returncode != 0:
            print(f"E2E coverage: FAILED - `coverage report` exited {summary.returncode} for {service}")
            ok = False
        # Only the TOTAL: the per-file table is hundreds of lines and the xml already holds it.
        total = next((line for line in summary.stdout.splitlines() if line.startswith("TOTAL")), None)
        if total is None:
            print(f"E2E coverage: FAILED - no TOTAL reported for {service}; the dataset measured nothing")
            ok = False
        print(f"E2E coverage [{service}] from {len(produced)} process file(s): {total or 'no TOTAL reported'}")
    print(f"E2E coverage: xml written to {COVERAGE_DIR}")
    # The marker the Makefile greps for. Printed last so a crash mid-report cannot produce it.
    print("E2E coverage: OK" if ok else "E2E coverage: FAILED")
    return ok


def serve(instance: str) -> None:
    require_free_ports()
    LOGS.mkdir(exist_ok=True)
    children: list[subprocess.Popen] = []
    stopping = False
    measuring_coverage = os.environ.get("E2E_COVERAGE") == "1"
    if measuring_coverage:
        COVERAGE_DIR.mkdir(parents=True, exist_ok=True)
        # Stale data from an earlier stack would be combined into this one and report lines
        # nothing in this run executed.
        for stale in COVERAGE_DIR.glob(".coverage.*"):
            stale.unlink()
        print("E2E coverage: servers will run under coverage; the report follows shutdown.")

    def stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with contextlib.ExitStack() as files:
        try:
            state = {
                "pid": os.getpid(),
                "instance": instance,
                "root": str(ROOT),
                "ready": False,
                "source": source_version(),
                "coverage": measuring_coverage,
            }
            STATE.write_text(json.dumps(state))
            for service, port in SERVICES.items():
                log = files.enter_context((LOGS / f"{service}_e2e.log").open("w"))
                commands = [["migrate", "--noinput"]]
                if service == "platform":
                    commands.append(["seed_e2e"])
                for args in commands:
                    print(f"E2E {service}: {' '.join(args)}", flush=True)
                    command = [sys.executable, "manage.py", *args]
                    setup = subprocess.Popen(
                        command,
                        cwd=ROOT / "services" / service,
                        env=environment(service),
                        stdout=log,
                        stderr=subprocess.STDOUT,
                    )
                    children.append(setup)
                    while setup.poll() is None:
                        if stopping:
                            raise RuntimeError("E2E setup cancelled.")
                        time.sleep(0.1)
                    children.remove(setup)
                    if setup.returncode:
                        raise subprocess.CalledProcessError(setup.returncode, command)
                    if stopping:
                        raise RuntimeError("E2E setup cancelled.")
                server_command = [sys.executable, "manage.py", "runserver", f"127.0.0.1:{port}", "--noreload"]
                server_env = environment(service)
                if measuring_coverage:
                    # `coverage run` rather than a sitecustomize hook: the stack owns this
                    # launch, so making it explicit here beats mutating site-packages.
                    server_command = [sys.executable, "-m", "coverage", "run", *server_command[1:]]
                    server_env.update(
                        COVERAGE_RCFILE=str(ROOT / "pyproject.toml"),
                        COVERAGE_FILE=str(COVERAGE_DIR / f".coverage.{service}"),
                    )
                children.append(
                    subprocess.Popen(
                        server_command,
                        cwd=ROOT / "services" / service,
                        env=server_env,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                    )
                )
            state["children"] = [child.pid for child in children]
            STATE.write_text(json.dumps(state))
            for _ in range(60):
                if stopping or any(child.poll() is not None for child in children):
                    raise RuntimeError("E2E server exited during startup. See logs/*_e2e.log.")
                try:
                    responses = [
                        requests.get(
                            f"http://localhost:{port}{'/auth/login/' if name == 'platform' else '/login/'}", timeout=1
                        )
                        for name, port in SERVICES.items()
                    ]
                    if all(response.status_code == 200 for response in responses):
                        break
                except requests.RequestException:
                    pass
                time.sleep(0.5)
            else:
                raise RuntimeError("E2E startup timed out. See logs/*_e2e.log.")
            check(during_startup=True)
            ready = json.loads(STATE.read_text())
            ready["ready"] = True
            STATE.write_text(json.dumps(ready))
            print("E2E ready. Run make test-e2e in another terminal. Logs: logs/{platform,portal}_e2e.log", flush=True)
            while not stopping:
                if any(child.poll() is not None for child in children):
                    raise RuntimeError("An E2E server exited. See logs/*_e2e.log.")
                time.sleep(0.5)
        finally:
            for child in children:
                if child.poll() is None:
                    child.terminate()
            for child in children:
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    # A killed server never ran its SIGTERM handler, so its coverage is lost.
                    print("E2E coverage: a server had to be killed; its data for this run is incomplete.")
                    child.kill()
                    child.wait()
            if measuring_coverage:
                # Reported here and not in `test()`: coverage writes on SIGTERM, which
                # `child.terminate()` above is what sends, so the data is only whole now.
                try:
                    report_coverage()
                except Exception as error:  # never mask the real shutdown reason
                    print(f"E2E coverage: reporting failed ({error}). Data kept in {COVERAGE_DIR}.")
            # Releasing the state file tells stop() we are done, so everything printed must be on
            # disk first: the Makefile greps the coverage verdict as soon as stop() returns.
            sys.stdout.flush()
            if STATE.exists() and json.loads(STATE.read_text()).get("instance") == instance:
                STATE.unlink()


# How long migrate, seeding and both servers get to come up. A GitHub runner migrates the SQLite
# database from scratch: 4 min 19 s on 2026-10-28 against the previous 5-minute budget, so two
# more migrations ran out of time. A stuck start still fails, just later.
_SETUP_SECONDS = 600


def start() -> None:
    require_free_ports()
    LOGS.mkdir(exist_ok=True)
    instance = uuid4().hex
    with (LOGS / "e2e-supervisor.log").open("w") as log:
        process = subprocess.Popen(
            # Unbuffered, so the coverage verdict is on disk before the state file is released.
            [sys.executable, "-u", str(Path(__file__).resolve()), "serve", "--instance", instance],
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    for _ in range(int(_SETUP_SECONDS / 0.5)):
        if process.poll() is not None:
            raise RuntimeError("E2E setup failed. See logs/e2e-supervisor.log and logs/*_e2e.log.")
        if STATE.exists():
            state = json.loads(STATE.read_text())
            if state.get("instance") == instance and state.get("ready"):
                print("E2E ready in background. Run make test-e2e; stop with make stop-e2e.")
                return
        time.sleep(0.5)
    process.terminate()
    process.wait(timeout=_shutdown_budget_seconds(os.environ.get("E2E_COVERAGE") == "1"))
    raise RuntimeError("E2E setup timed out; stopped only the supervisor created by this command.")


# How long a supervisor gets to shut down. With coverage on, its shutdown also combines and
# reports coverage for both services before it releases the state file, and the Makefile reads
# that verdict straight after stop(). On a GitHub runner the reporting alone outran 20 seconds.
_SHUTDOWN_SECONDS = 20
_COVERAGE_SHUTDOWN_SECONDS = 600


def _shutdown_budget_seconds(coverage: bool) -> int:
    return _COVERAGE_SHUTDOWN_SECONDS if coverage else _SHUTDOWN_SECONDS


def stop() -> None:
    state = read_state()
    os.kill(state["pid"], signal.SIGTERM)
    deadline = time.monotonic() + _shutdown_budget_seconds(bool(state.get("coverage")))
    while time.monotonic() < deadline:
        if not STATE.exists() or json.loads(STATE.read_text()).get("instance") != state["instance"]:
            return
        time.sleep(0.1)
    raise RuntimeError("Owned E2E supervisor did not finish stopping. Inspect logs/e2e-supervisor.log.")


def test(paths: list[str]) -> int:
    state = check()
    # Recheck after health probes: runserver --noreload must still be executing this source.
    source = require_stack_source(state)
    artifact = ROOT / "output/playwright/runs" / time.strftime("%Y%m%d-%H%M%S")
    artifact.mkdir(parents=True, exist_ok=False)
    command = [
        sys.executable,
        "-m",
        "pytest",
        *(paths or ["tests/e2e/"]),
        "-v",
        # The pytest process drives a browser and imports no business code; the coverage that
        # matters is collected inside the servers, by `serve()`.
        "--no-cov",
        f"--junitxml={artifact / 'junit.xml'}",
        # Playwright tracing is dropped when the servers are under coverage. Measured: the same
        # file gives 21 passed / 0 errors normally and 21 passed / 3 errors with both
        # instrumentations on, every error a `Tracing.stop: ENOENT` on the trace artifact rather
        # than a test failure. A coverage run wants the number; `make test-e2e` keeps the traces.
        "--tracing=off" if state.get("coverage") else "--tracing=retain-on-failure",
        "--screenshot=only-on-failure",
        f"--output={artifact / 'browser'}",
    ]
    with (artifact / "pytest.log").open("w") as log:
        process = subprocess.Popen(
            command, cwd=ROOT, env=environment(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        assert process.stdout is not None
        for line in process.stdout:
            print(line, end="", flush=True)
            log.write(line)
        pytest_code = process.wait()
    source_changed = source != source_version()
    code = pytest_code or int(source_changed)
    if source_changed:
        print("E2E source changed during the run; results are diagnostic only. Restart the stack and repeat.")
    for service in SERVICES:
        shutil.copy2(LOGS / f"{service}_e2e.log", artifact)
    shutil.copy2(FIXTURES, artifact)
    (artifact / "run.json").write_text(
        json.dumps(
            {
                **source,
                "source_changed_during_run": source_changed,
                "pytest_exit_code": pytest_code,
                "exit_code": code,
                "command": command,
                "stack": state,
            },
            indent=2,
        )
        + "\n"
    )
    print(f"E2E evidence: {artifact}")
    return code


def source_version() -> dict[str, str | bool]:
    """Bind the source tree to its commit, including commits with identical trees."""
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    return {"head": head, **source_fingerprint()}


def require_stack_source(state: dict) -> dict[str, str | bool]:
    source = source_version()
    if state.get("source") != source:
        raise RuntimeError(
            "E2E stack source differs from the current checkout or has no startup fingerprint. "
            "Run make stop-e2e, then make dev-e2e before testing."
        )
    return source


def source_fingerprint() -> dict[str, str | bool]:
    """Include staged, unstaged and untracked source, without copying its contents."""
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT)
    diff = subprocess.check_output(["git", "diff", "HEAD", "--binary"], cwd=ROOT)
    untracked = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=ROOT)
    digest = hashlib.sha256(tree + b"\0" + diff)
    for raw_name in sorted(untracked.split(b"\0")):
        if raw_name:
            digest.update(raw_name + b"\0")
            path = ROOT / os.fsdecode(raw_name)
            digest.update(os.fsencode(os.readlink(path)) if path.is_symlink() else path.read_bytes())
    return {"source_sha256": digest.hexdigest(), "dirty": bool(diff or untracked)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("serve", "start", "stop", "check", "csp-check", "test"))
    parser.add_argument("--instance", default=uuid4().hex)
    parser.add_argument("paths", nargs="*")
    args = parser.parse_args()
    try:
        if args.action == "serve":
            if "--instance" not in sys.argv:
                os.execv(  # noqa: S606 -- replace with this interpreter and this owned script, without a shell
                    sys.executable,
                    [sys.executable, str(Path(__file__).resolve()), "serve", "--instance", args.instance],
                )
            serve(args.instance)
        elif args.action == "start":
            start()
        elif args.action == "stop":
            stop()
        elif args.action == "check":
            check()
            print(
                "E2E prerequisites verified: owned servers, logs, fixtures, sessions and signed portal communication."
            )
        elif args.action == "csp-check":
            served = csp_check(os.environ.get("EXPECTED_CSP_PROFILE", ""))
            print(f"🔒 [CSP E2E] The running stack serves the enforced {served} policy.")
        else:
            return test(args.paths)
    except (RuntimeError, subprocess.CalledProcessError, requests.RequestException) as exc:
        print(f"E2E: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
