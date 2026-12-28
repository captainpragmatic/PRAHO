"""Controller dependencies belong to Platform's runtime, including its background worker."""

import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_controller_is_platform_scoped_and_locked() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    groups = project["dependency-groups"]
    assert "ansible-core==2.20.6" in groups["platform"]
    assert not any("ansible" in item for item in groups["portal"])
    locked = tomllib.loads((ROOT / "uv.lock").read_text())
    assert any(package["name"] == "ansible-core" and package["version"] == "2.20.6" for package in locked["package"])


def test_runtime_images_and_native_units_provide_controller_paths() -> None:
    dockerfile = (ROOT / "deploy/platform/Dockerfile").read_text()
    runtime = dockerfile.rsplit("FROM ", 1)[1]
    assert "openssh-client" in runtime
    assert "COPY --from=builder /opt/praho-ansible/collections" in runtime
    for name in ("praho-platform", "praho-qcluster"):
        unit = (ROOT / f"deploy/ansible/roles/praho-native/templates/{name}.service.j2").read_text()
        assert "ANSIBLE_COLLECTIONS_PATH=/opt/praho-ansible/collections" in unit
        assert f"ANSIBLE_HOME=/run/{name}/ansible" in unit
        assert f"ANSIBLE_LOCAL_TEMP=/run/{name}/ansible/tmp" in unit
        assert f"RuntimeDirectory={name}" in unit and "RuntimeDirectoryMode=0700" in unit
        assert "ProtectHome=yes" in unit and "ProtectSystem=strict" in unit
    requirements = yaml.safe_load((ROOT / "services/platform/infrastructure/ansible/requirements.yml").read_text())
    assert {item["name"] for item in requirements["collections"]} == {
        "community.general",
        "ansible.posix",
        "community.mysql",
        "ansible.mysql",
    }
    assert all(item["version"][0].isdigit() for item in requirements["collections"])


def _role_names(node: object) -> set[str]:
    """Every role a playbook or task list uses: `roles:` entries and include_role/import_role names."""
    found: set[str] = set()
    if isinstance(node, list):
        for item in node:
            found |= _role_names(item)
    elif isinstance(node, dict):
        for entry in node.get("roles", []) or []:
            found.add(entry if isinstance(entry, str) else entry.get("role") or entry["name"])
        for module in ("include_role", "import_role", "ansible.builtin.include_role", "ansible.builtin.import_role"):
            if isinstance(node.get(module), dict):
                found.add(node[module]["name"])
        for value in node.values():
            found |= _role_names(value)
    return found


def test_runtime_image_carries_every_role_the_node_playbooks_use() -> None:
    """Platform runs the node playbooks from its image; roles_path points at the shared deploy/ansible/roles (#777)."""
    playbooks = ROOT / "services/platform/infrastructure/ansible/playbooks"
    roles = ROOT / "deploy/ansible/roles"
    needed: set[str] = set()
    for path in playbooks.glob("*.yml"):
        needed |= _role_names(yaml.safe_load(path.read_text()))
    pending = set(needed)
    while pending:  # roles that include other roles
        role = pending.pop()
        for tasks in (roles / role / "tasks").glob("*.yml"):
            for name in _role_names(yaml.safe_load(tasks.read_text())) - needed:
                needed.add(name)
                pending.add(name)
    assert {"ssh-hardening", "virtualmin-web-only", "etckeeper"} <= needed
    runtime = (ROOT / "deploy/platform/Dockerfile").read_text().rsplit("FROM ", 1)[1]
    ignored = (ROOT / ".dockerignore").read_text().splitlines()
    # .dockerignore drops deploy/ansible from the build context; each role the image copies is re-included after it,
    # or the COPY fails the build ("excluded by .dockerignore").
    assert "deploy/ansible" in ignored
    for role in sorted(needed):
        assert f"!deploy/ansible/roles/{role}" in ignored[ignored.index("deploy/ansible") :], role
        assert (roles / role / "tasks/main.yml").is_file(), role
        assert f"COPY deploy/ansible/roles/{role}/ /app/deploy/ansible/roles/{role}/" in runtime, role


def _collections(node: object) -> set[str]:
    """Collections named by fully qualified module keys, e.g. community.mysql.mysql_db -> community.mysql."""
    found: set[str] = set()
    if isinstance(node, list):
        for item in node:
            found |= _collections(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            parts = str(key).split(".")
            if len(parts) == 3 and all(part.isidentifier() for part in parts):
                found.add(".".join(parts[:2]))
            found |= _collections(value)
    return found - {"ansible.builtin", "ansible.legacy"}


def test_runtime_image_installs_every_collection_the_node_playbooks_use() -> None:
    """The image installs only requirements.yml's collections; blesta.yml needs community.mysql (#777)."""
    playbooks = ROOT / "services/platform/infrastructure/ansible/playbooks"
    roles = ROOT / "deploy/ansible/roles"
    needed: set[str] = set()
    used_roles: set[str] = set()
    for path in playbooks.glob("*.yml"):
        document = yaml.safe_load(path.read_text())
        needed |= _collections(document)
        used_roles |= _role_names(document)
    for role in used_roles:
        for tasks in (roles / role / "tasks").glob("*.yml"):
            needed |= _collections(yaml.safe_load(tasks.read_text()))
    assert {"community.general", "ansible.posix", "community.mysql"} <= needed
    requirements = yaml.safe_load((ROOT / "services/platform/infrastructure/ansible/requirements.yml").read_text())
    pinned = {item["name"]: item["version"] for item in requirements["collections"]}
    for collection in sorted(needed):
        assert collection in pinned, collection
        assert pinned[collection][0].isdigit() and pinned[collection].count(".") == 2, collection
