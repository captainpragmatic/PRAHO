"""Galaxy first, GitHub at pinned release commits when Galaxy is down, and the installed versions checked either way.

Galaxy returned 503 for days in December 2026, and every CI path that installs collections failed before any test ran.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template

ROOT = Path(__file__).resolve().parents[2]
ANSIBLE = ROOT / "services/platform/infrastructure/ansible"
INSTALLER = ROOT / "scripts/install-ansible-collections.sh"
BASH = shutil.which("bash") or "/bin/bash"
FALLBACK = re.compile(r"git\+https://github\.com/ansible-collections/([a-z_]+\.[a-z_]+)\.git,([0-9a-f]+)")
GALAXY_PIN = re.compile(r"\b([a-z_]+\.[a-z_]+):([0-9][0-9.]*)\b")
# Only the native controller image needs it, so it has no entry in requirements.yml or requirements-github.yml.
# The peeled commit of tag 4.2.0, checked with `git ls-remote` on 2026-12-28.
POSTGRESQL = ("community.postgresql", "4.2.0", "015b88136d4ec5490ce91515b5def8b1f272afa3")


def galaxy_pins() -> dict[str, str]:
    collections = yaml.safe_load((ANSIBLE / "requirements.yml").read_text())["collections"]
    return {entry["name"]: str(entry["version"]) for entry in collections}


def github_pins() -> dict[str, tuple[str, str]]:
    """Collection name to (tag, commit), as requirements-github.yml lists them."""
    text = (ANSIBLE / "requirements-github.yml").read_text()
    tags = dict(re.findall(r"version: ([0-9a-f]+)  # tag (\S+)", text))
    pins = {}
    for entry in yaml.safe_load(text)["collections"]:
        match = re.fullmatch(r"https://github\.com/ansible-collections/([a-z_]+\.[a-z_]+)\.git", entry["name"])
        assert match and entry["type"] == "git", entry
        pins[match[1]] = (tags[entry["version"]], entry["version"])
    return pins


def test_the_github_file_pins_every_galaxy_collection_at_its_release_tag() -> None:
    pins = github_pins()
    assert {name: tag for name, (tag, _commit) in pins.items()} == galaxy_pins()
    assert all(re.fullmatch(r"[0-9a-f]{40}", commit) for _tag, commit in pins.values())


@pytest.mark.parametrize(
    ("path", "collections"),
    [
        ("tests/deploy/ssh/Dockerfile", {"ansible.posix", "community.general"}),
        ("tests/deploy/native/Dockerfile", {"ansible.posix", "community.general", "community.postgresql"}),
        (".github/workflows/nightly.yml", {"ansible.posix"}),
    ],
)
def test_every_inline_fallback_installs_the_galaxy_release_from_its_pinned_commit(
    path: str, collections: set[str]
) -> None:
    text = (ROOT / path).read_text()
    known = {name: commit for name, (_tag, commit) in github_pins().items()}
    known[POSTGRESQL[0]] = POSTGRESQL[2]
    versions = galaxy_pins() | {POSTGRESQL[0]: POSTGRESQL[1]}
    fallback = dict(FALLBACK.findall(text))
    assert fallback == {name: known[name] for name in collections}
    assert dict(GALAXY_PIN.findall(text)) == {name: versions[name] for name in collections}
    assert "--no-deps" in text and "--force" in text
    assert "FILES.json" in text, "a killed install keeps its MANIFEST.json; the check must look at the files too"
    # The installed versions are checked after either source, as name=version pairs.
    assert set(re.findall(r"\b([a-z_]+\.[a-z_]+)=([0-9.]+)\b", text)) == {
        (name, versions[name]) for name in collections
    }


def test_general_integration_installs_through_the_make_target() -> None:
    jobs = yaml.safe_load((ROOT / ".github/workflows/integration.yml").read_text())["jobs"]
    commands = [step.get("run", "") for step in jobs["integration-suite"]["steps"]]
    assert not any("ansible-galaxy" in command for command in commands)
    assert any(command.strip() == "make ansible-collections" for command in commands)


# community.mysql 5.0.2 redirects mysql_db, mysql_user and the rest to ansible.mysql, which its MANIFEST.json declares.
DEPENDENCIES = {"community.mysql": {"ansible.mysql": ">=4.2.1"}}


def write_manifests(
    destination: str | Path,
    versions: dict[str, str],
    *,
    missing_file: bool = False,
    dependencies: dict[str, dict[str, str]] | None = None,
) -> None:
    """Lay collections out as ansible-galaxy does: MANIFEST.json, then FILES.json, then the files it lists."""
    root = Path(destination)
    root = root if root.name == "ansible_collections" else root / "ansible_collections"
    for name, version in versions.items():
        namespace, collection = name.split(".")
        folder = root / namespace / collection
        (folder / "plugins").mkdir(parents=True, exist_ok=True)
        info = {"namespace": namespace, "name": collection, "version": version}
        info["dependencies"] = (dependencies or {}).get(name, {})
        (folder / "MANIFEST.json").write_text(json.dumps({"collection_info": info}))
        files = [{"name": ".", "ftype": "dir"}, {"name": "plugins", "ftype": "dir"}]
        files.append({"name": "plugins/module.py", "ftype": "file"})
        (folder / "FILES.json").write_text(json.dumps({"files": files, "format": 1}))
        if not missing_file:
            (folder / "plugins/module.py").write_text("")


@pytest.mark.parametrize(
    ("installed", "missing_file", "succeeds"), [("2.2.0", False, True), ("2.1.9", False, False), ("2.2.0", True, False)]
)
def test_nightly_needs_no_source_when_the_pin_is_already_installed(
    tmp_path: Path, installed: str, *, missing_file: bool, succeeds: bool
) -> None:
    # A host that already has the pin must not depend on Galaxy or GitHub being reachable; a killed install, whose
    # MANIFEST.json is written first, is not "already installed".
    steps = yaml.safe_load((ROOT / ".github/workflows/nightly.yml").read_text())["jobs"]["nightly"]["steps"]
    (step,) = [step["run"] for step in steps if step.get("name") == "Install the pinned native transport collection"]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "uv").write_text(f'#!/bin/sh\necho "$@" >> "{tmp_path}/uv.log"\nexit 1\n')
    (bin_dir / "uv").chmod(0o755)
    write_manifests(tmp_path / ".ansible/collections", {"ansible.posix": installed}, missing_file=missing_file)
    run = subprocess.run(  # noqa: S603 -- the workflow's own step against a failing uv stub
        [BASH, "-c", step],
        env={"PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(tmp_path)},
        capture_output=True,
        check=False,
        text=True,
        timeout=60,
    )
    assert (run.returncode == 0) is succeeds, run.stderr
    assert (tmp_path / "uv.log").exists() is not succeeds


Stub = tuple[Path, dict[str, str], Path]


@pytest.fixture
def stub(tmp_path: Path) -> Stub:
    """A venv bin directory with the real ansible-config, and an ansible-galaxy that logs its arguments and lays out
    collections at its -p as STUB_GALAXY says."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # Wrappers, not symlinks: a symlinked interpreter loses its venv and with it PyYAML.
    for tool in ("python", "ansible-config"):
        real = Path(sys.executable).with_name(tool)
        assert real.exists(), real
        (bin_dir / tool).write_text(f'#!/bin/sh\nexec "{real}" "$@"\n')
        (bin_dir / tool).chmod(0o755)
    galaxy = bin_dir / "ansible-galaxy"
    galaxy.write_text(
        f"#!{sys.executable}\n"
        + f"import sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\n"
        + """
import json, os
from test_ansible_collection_sources import write_manifests
args = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(json.dumps(args) + "\\n")
mode, github = os.environ["STUB_GALAXY"], args[args.index("-r") + 1].endswith("requirements-github.yml")
if mode == "both-down" or (mode == "down" and not github):
    sys.exit(1)
if mode != "noop":
    versions = json.loads(os.environ["STUB_VERSIONS"])
    if mode == "wrong":
        versions = dict.fromkeys(versions, "0.0.1")
    versions |= json.loads(os.environ.get("STUB_EXTRA", "{}"))
    dependencies = json.loads(os.environ["STUB_DEPENDENCIES"])
    write_manifests(args[args.index("-p") + 1], versions, missing_file=mode == "partial", dependencies=dependencies)
"""
    )
    galaxy.chmod(0o755)
    destination = tmp_path / "collections"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "ANSIBLE_COLLECTIONS_PATH": f"{destination}:{tmp_path / 'elsewhere'}",
        "STUB_LOG": str(tmp_path / "calls.jsonl"),
        "STUB_VERSIONS": json.dumps(galaxy_pins()),
        "STUB_DEPENDENCIES": json.dumps(DEPENDENCIES),
    }
    return bin_dir, env, destination


def install(stub: Stub, mode: str, **env: str | None) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    bin_dir, base, _destination = stub
    environment = {key: value for key, value in (base | {"STUB_GALAXY": mode} | env).items() if value is not None}
    run = subprocess.run(  # noqa: S603 -- the repository's own script against a stub venv
        [BASH, str(INSTALLER), str(bin_dir)],
        env=environment,
        cwd=base["HOME"],
        capture_output=True,
        check=False,
        text=True,
        timeout=60,
    )
    log = Path(base["STUB_LOG"])
    calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return run, calls


def test_a_working_galaxy_installs_requirements_and_never_reaches_github(stub: Stub) -> None:
    run, calls = install(stub, "ok")
    assert run.returncode == 0, run.stderr
    (call,) = calls
    assert call[call.index("-r") + 1] == str(ANSIBLE / "requirements.yml")
    assert call[call.index("-p") + 1] == str(stub[2]) and "--force" in call
    assert "GitHub" not in run.stdout + run.stderr


def test_an_unavailable_galaxy_installs_the_pinned_commits_from_github(stub: Stub) -> None:
    run, calls = install(stub, "down")
    assert run.returncode == 0, run.stderr
    _galaxy, github = calls
    assert github[github.index("-r") + 1] == str(ANSIBLE / "requirements-github.yml")
    assert {"--no-deps", "--force"} <= set(github) and github[github.index("-p") + 1] == str(stub[2])
    assert "Galaxy unavailable, installing pinned commits from GitHub" in run.stdout + run.stderr


def test_pins_already_in_the_install_path_need_no_source_at_all(stub: Stub) -> None:
    write_manifests(stub[2], galaxy_pins(), dependencies=DEPENDENCIES)
    run, calls = install(stub, "both-down")
    assert run.returncode == 0, run.stderr
    assert calls == []


@pytest.mark.parametrize("missing_file", [False, True])
def test_a_wrong_version_or_a_killed_install_is_replaced(stub: Stub, *, missing_file: bool) -> None:
    # A killed install leaves MANIFEST.json, written first, with some of FILES.json's files missing.
    pins = galaxy_pins()
    versions = pins if missing_file else dict.fromkeys(pins, "0.0.1")
    write_manifests(stub[2], versions, missing_file=missing_file, dependencies=DEPENDENCIES)
    run, calls = install(stub, "ok")
    assert run.returncode == 0, run.stderr
    (call,) = calls
    assert "--force" in call


@pytest.mark.parametrize(
    ("collections_path", "config", "expected"),
    [
        ("{home}/env/ansible_collections", None, "{home}/env/ansible_collections"),
        ("~/tilde", None, "{home}/tilde"),
        (None, "[defaults]\ncollections_path = ~/configured\n", "{home}/configured"),
    ],
)
def test_the_install_path_is_ansibles_own_first_collection_path(
    stub: Stub, collections_path: str | None, config: str | None, expected: str
) -> None:
    home = stub[1]["HOME"]
    if config:
        Path(home, ".ansible.cfg").write_text(config)
    run, calls = install(stub, "ok", ANSIBLE_COLLECTIONS_PATH=collections_path and collections_path.format(home=home))
    assert run.returncode == 0, run.stderr
    (call,) = calls
    assert call[call.index("-p") + 1] == expected.format(home=home)


@pytest.mark.parametrize(("extra", "succeeds"), [(None, False), ("0.9.0", False), ("1.2.0", True)])
def test_every_declared_dependency_must_be_installed_in_range(stub: Stub, extra: str | None, *, succeeds: bool) -> None:
    # A --no-deps install brings no dependencies: a collection whose modules redirect into one it does not find is
    # installed in name only. community.extra stands in for any dependency that no pin covers.
    dependencies = DEPENDENCIES | {"community.general": {"community.extra": ">=1.0.0,<2.0.0"}}
    run, _calls = install(
        stub,
        "ok",
        STUB_DEPENDENCIES=json.dumps(dependencies),
        STUB_EXTRA=json.dumps({"community.extra": extra} if extra else {}),
    )
    assert (run.returncode == 0) is succeeds, run.stderr
    if not succeeds:
        assert "community.extra" in run.stderr


@pytest.mark.parametrize("mode", ["wrong", "noop", "partial", "both-down"])
def test_anything_but_the_pinned_versions_in_the_install_path_fails(stub: Stub, mode: str) -> None:
    # noop: the install "succeeds" without writing, as when a copy elsewhere satisfies ansible-galaxy.
    # partial: a listed file is missing.
    run, _calls = install(stub, mode)
    assert run.returncode != 0
    assert "✅" not in run.stdout


# --- The production paths: the native role and the Platform image ---------------------------------------------------

RUNTIME_COLLECTIONS = "/opt/praho-ansible/collections"
OPERATOR_TASKS = ROOT / "deploy/ansible/roles/praho-native/tasks/platform-operator.yml"
PLATFORM_IMAGE = ROOT / "deploy/platform/Dockerfile"


STAGED_INSTALLER = "/opt/praho-ansible/installer"


def operator_tasks() -> dict[str, dict[str, Any]]:
    return {task["name"]: task for task in yaml.safe_load(OPERATOR_TASKS.read_text())}


def render(template: str, **variables: object) -> str:
    return str(Templar(loader=DataLoader(), variables=variables).template(trust_as_template(template)))


def staging(release_has_installer: bool) -> dict[str, object]:
    return {
        "project_root": "/srv/praho",
        "role_path": str(ROOT / "deploy/ansible/roles/praho-native"),
        "release_collection_installer": {"stat": {"exists": release_has_installer}},
    }


@pytest.mark.parametrize("release_has_installer", [True, False])
def test_root_runs_only_the_root_owned_copy_of_the_installer(*, release_has_installer: bool) -> None:
    # The deployed tree belongs to project_user: root never executes from it.
    task = operator_tasks()["Install pinned runtime Ansible collections"]
    bash, installer, bin_dir = task["command"]["argv"]
    variables = staging(release_has_installer)
    assert bash == "/bin/bash"
    assert render(installer, **variables) == f"{STAGED_INSTALLER}/scripts/install-ansible-collections.sh"
    assert not render(installer, **variables).startswith("/srv/praho")
    assert render(bin_dir, **variables) == "/srv/praho/.venv-linux/bin"
    # The installer reads its install path from Ansible's own first collection path.
    assert task["environment"]["ANSIBLE_COLLECTIONS_PATH"] == RUNTIME_COLLECTIONS
    assert task["changed_when"] == "'Installing' in runtime_collections.stdout"


@pytest.mark.parametrize("release_has_installer", [True, False])
def test_the_installer_is_staged_as_root_from_the_release_or_for_an_older_release_from_this_controller(
    *, release_has_installer: bool
) -> None:
    tasks = operator_tasks()
    found = tasks["Find the deployed release's collection installer"]["stat"]
    assert found["path"] == "{{ project_root }}/src/scripts/install-ansible-collections.sh"
    directories = tasks["Create the root-owned installer directories"]
    assert "when" not in directories
    assert (directories["file"]["owner"], directories["file"]["group"], directories["file"]["mode"]) == (
        "root",
        "root",
        "0755",
    )
    assert "" in directories["loop"] and "scripts" in directories["loop"]
    stage = tasks["Stage the collection installer and its GitHub pins"]
    assert "when" not in stage
    variables = staging(release_has_installer)
    remote = render(str(stage["copy"]["remote_src"]), **variables)
    assert remote == str(release_has_installer)
    staged = {}
    for item in stage["loop"]:
        source = render(stage["copy"]["src"], **variables, item=item)
        assert render(stage["copy"]["dest"], **variables, item=item) == f"{STAGED_INSTALLER}/{item['path']}"
        assert (stage["copy"]["owner"], stage["copy"]["group"]) == ("root", "root")
        staged[item["path"]] = (source, render(stage["copy"]["mode"], **variables, item=item))
    if release_has_installer:
        # The release's own installer and GitHub pins, which match its requirements.yml.
        expected = {path: f"/srv/praho/src/{path}" for path in staged}
        assert {path: source for path, (source, _mode) in staged.items()} == expected
    else:
        # A release from before the installer (a rollback past it): this controller's copies.
        assert {path: Path(source).resolve() for path, (source, _mode) in staged.items()} == {
            "scripts/install-ansible-collections.sh": INSTALLER,
            "services/platform/infrastructure/ansible/requirements-github.yml": ANSIBLE / "requirements-github.yml",
        }
    assert {path: mode for path, (_source, mode) in staged.items()} == {
        "scripts/install-ansible-collections.sh": "0755",
        "services/platform/infrastructure/ansible/requirements-github.yml": "0644",
    }
    own = tasks["Stage the release's own pins"]
    assert "when" not in own
    assert own["copy"]["remote_src"] is True
    assert own["copy"]["src"] == "{{ project_root }}/src/services/platform/infrastructure/ansible/requirements.yml"
    assert own["copy"]["dest"] == f"{STAGED_INSTALLER}/services/platform/infrastructure/ansible/requirements.yml"
    assert (own["copy"]["owner"], own["copy"]["group"], own["copy"]["mode"]) == ("root", "root", "0644")
    names = list(tasks)
    assert (
        names.index("Find the deployed release's collection installer")
        < names.index("Create the root-owned installer directories")
        < names.index("Stage the collection installer and its GitHub pins")
        < names.index("Stage the release's own pins")
        < names.index("Install pinned runtime Ansible collections")
    )


def test_a_rerun_with_the_pins_in_place_reports_no_change(stub: Stub) -> None:
    # The role's changed_when reads stdout for ansible-galaxy's "Installing": the check-first exit never prints it.
    write_manifests(stub[2], galaxy_pins(), dependencies=DEPENDENCIES)
    run, calls = install(stub, "both-down")
    assert run.returncode == 0, run.stderr
    assert calls == []
    assert "Installing" not in run.stdout


def test_the_platform_image_installs_requirements_yml_through_the_installer() -> None:
    builder = PLATFORM_IMAGE.read_text().split("\nFROM ")[1]
    # The installer finds both requirements files where they sit in the repository, relative to itself.
    assert "COPY scripts/install-ansible-collections.sh /build/scripts/" in builder
    assert (
        "COPY services/platform/infrastructure/ansible/requirements.yml"
        " services/platform/infrastructure/ansible/requirements-github.yml"
        " /build/services/platform/infrastructure/ansible/"
    ) in builder
    assert (
        f"RUN ANSIBLE_COLLECTIONS_PATH={RUNTIME_COLLECTIONS} /build/scripts/install-ansible-collections.sh"
        " /app/.venv/bin"
    ) in builder
    # The build context keeps them: .dockerignore drops no parent of these paths.
    ignored = [line for line in (ROOT / ".dockerignore").read_text().splitlines() if line and line[0] not in "#!"]
    assert not {"scripts", "services", "services/platform", "services/platform/infrastructure"} & set(ignored)


def test_no_deploy_path_calls_ansible_galaxy_itself() -> None:
    # Every production install goes through scripts/install-ansible-collections.sh, which owns the GitHub fallback.
    raw = [
        str(path.relative_to(ROOT))
        for path in (ROOT / "deploy").rglob("*")
        if path.is_file() and "ansible-galaxy collection install" in path.read_text(errors="replace")
    ]
    assert raw == []
