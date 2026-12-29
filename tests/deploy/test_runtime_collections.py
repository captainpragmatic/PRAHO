"""Root's half of the native collection install: copy what the project user staged, validate the copy, then switch.

The program runs here as the test user, who stands in for root: the published tree must belong to the running user.
"""

from __future__ import annotations

import errno
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from ansible.galaxy.dependency_resolution.versioning import meets_requirements

ROOT = Path(__file__).resolve().parents[2]
PROGRAM = ROOT / "deploy/ansible/roles/praho-native/files/runtime_collections.py"
PINS = {"community.general": "12.6.1", "community.mysql": "5.0.2"}
STAGED = {**PINS, "ansible.mysql": "5.2.1", "community.unpinned": "1.0.0"}
DEPENDENCIES = {"community.mysql": {"ansible.mysql": ">=4.2.1"}}


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def lay_out(staging: Path, versions: dict[str, str], dependencies: dict[str, dict[str, str]] = DEPENDENCIES) -> None:
    """Collections as ansible-galaxy installs them: MANIFEST.json, FILES.json and exactly the files it lists."""
    for collection, version in versions.items():
        namespace, name = collection.split(".")
        folder = staging / namespace / name
        (folder / "plugins/modules").mkdir(parents=True)
        listed = [{"name": path, "ftype": "dir", "chksum_type": None, "chksum_sha256": None, "format": 1}
                  for path in (".", "plugins", "plugins/modules")]  # fmt: skip
        for path, content in {"README.md": b"readme\n", "plugins/modules/thing.py": f"# {version}\n".encode()}.items():
            (folder / path).write_bytes(content)
            (folder / path).chmod(0o644)
            listed.append({"name": path, "ftype": "file", "chksum_type": "sha256", "chksum_sha256": sha256(content)})
        # ansible-galaxy keeps a link to a file in the same collection; FILES.json lists it as that file's content.
        (folder / "plugins/modules/alias.py").symlink_to("../../README.md")
        listed.append({"name": "plugins/modules/alias.py", "ftype": "file", "chksum_type": "sha256",
                       "chksum_sha256": sha256(b"readme\n")})  # fmt: skip
        listing = json.dumps({"files": listed, "format": 1}).encode()
        (folder / "FILES.json").write_bytes(listing)
        info = {"namespace": namespace, "name": name, "version": version, "dependencies": dependencies.get(collection, {})}
        recorded = {"name": "FILES.json", "ftype": "file", "chksum_type": "sha256", "chksum_sha256": sha256(listing)}
        (folder / "MANIFEST.json").write_text(json.dumps({"collection_info": info, "file_manifest_file": recorded}))
    for path in [staging, *staging.rglob("*")]:
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() else 0o644)


class Host:
    def __init__(self, tmp_path: Path) -> None:
        self.base = tmp_path / "opt-praho-ansible"
        self.staging = tmp_path / "project/.cache/ansible-collections/ansible_collections"
        self.base.mkdir(mode=0o755)
        self.staging.mkdir(parents=True)
        lay_out(self.staging, STAGED)

    def run(self, action: str, pins: dict[str, str] = PINS, staging: Path | None = None) -> subprocess.CompletedProcess[str]:
        arguments = [action, "--base", str(self.base), "--pins", json.dumps(pins)]
        if action == "publish":
            arguments += ["--staging", str(staging or self.staging)]
        return subprocess.run(  # noqa: S603 -- the repository's own program on a temporary tree
            [sys.executable, "-I", "-B", str(PROGRAM), *arguments], capture_output=True, text=True, check=False, cwd="/"
        )

    def publish(self) -> str:
        run = self.run("publish")
        assert run.returncode == 0, run.stderr
        return str(json.loads(run.stdout)["published"])

    def active(self) -> str:
        return os.readlink(self.base / "collections")

    def releases(self) -> set[str]:
        return {path.name for path in (self.base / "releases").iterdir()}

    def module(self, collection: str, base: Path | None = None) -> Path:
        return (base or self.staging) / collection.replace(".", "/") / "plugins/modules/thing.py"


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path.resolve())


def test_a_publish_copies_the_pins_and_their_dependencies_as_new_files_then_points_the_runtime_at_them(
    host: Host,
) -> None:
    release = host.publish()
    assert host.active() == f"releases/{release}"
    tree = host.base / "releases" / release / "ansible_collections"
    assert {f"{path.parent.name}.{path.name}" for path in tree.glob("*/*")} == {*PINS, "ansible.mysql"}
    for path in tree.rglob("*"):
        info = path.lstat()
        assert info.st_uid == os.geteuid()
        assert oct(info.st_mode & 0o7777) == ("0o755" if path.is_dir() else "0o644"), path
        assert not path.is_symlink() and (path.is_dir() or path.is_file()), path
    assert (tree / "community/general/plugins/modules/alias.py").read_text() == "readme\n"
    for collection in (*PINS, "ansible.mysql"):
        copied, staged = host.module(collection, tree).stat(), host.module(collection).stat()
        assert (copied.st_dev, copied.st_ino) != (staged.st_dev, staged.st_ino)
    assert json.loads(host.run("check").stdout) == {"valid": True, "release": release, "problems": []}


def damage(host: Host, how: str) -> None:
    tree = host.base / "collections/ansible_collections"
    module = host.module("community.general", tree)
    module.chmod(0o666 if how == "writable" else 0o644)
    if how == "edited":
        module.write_text("# edited\n")
    elif how == "extra":
        (module.parent / "extra.py").write_text("")
        (module.parent / "extra.py").chmod(0o644)
    elif how == "missing dependency":
        shutil.rmtree(tree / "ansible/mysql")
    elif how == "unreadable":  # root could hash it, the services could not load it
        module.chmod(0o600)
    elif how == "unsearchable":
        module.parent.chmod(0o700)
    elif how == "writable collections":
        tree.chmod(0o775)
    elif how == "writable releases":
        (host.base / "releases").chmod(0o777)


@pytest.mark.parametrize(
    "how",
    ["edited", "extra", "writable", "missing dependency", "unreadable", "unsearchable", "writable collections",
     "writable releases"],
)  # fmt: skip
def test_check_fails_on_a_damaged_runtime_a_different_pin_or_none_at_all(host: Host, how: str) -> None:
    assert host.run("check").returncode == 1  # nothing published yet
    host.publish()
    assert host.run("check", pins={**PINS, "community.general": "12.6.0"}).returncode == 1
    assert host.run("check").returncode == 0
    damage(host, how)
    run = host.run("check")
    assert run.returncode == 1
    assert json.loads(run.stdout)["valid"] is False


def plant(host: Host, how: str, tmp_path: Path) -> Path | None:
    """Change the staging tree as the project user could; return a staging path to publish from instead."""
    module = host.module("community.general")
    outside = tmp_path / "outside"
    outside.write_bytes(module.read_bytes())
    if how == "symlink":
        module.unlink()
        module.symlink_to(outside)
    elif how == "link out":
        module.unlink()
        module.symlink_to(os.path.relpath(outside, module.parent))
    elif how == "link to a link":
        module.unlink()
        module.symlink_to("alias.py")
    elif how == "hardlink":
        module.unlink()
        os.link(outside, module)
    elif how == "fifo":
        os.mkfifo(module.parent / "pipe")
    elif how == "linked directory":
        shutil.move(host.staging / "community", tmp_path / "community")
        (host.staging / "community").symlink_to(tmp_path / "community")
    elif how == "linked staging path":
        (tmp_path / "linked").symlink_to(host.staging.parent)
        return tmp_path / "linked/ansible_collections"
    elif how == "edited":
        module.write_text("# not what FILES.json lists\n")
    elif how == "wrong version":
        shutil.rmtree(host.staging / "community/general")
        lay_out(host.staging, {"community.general": "12.6.0"})
    elif how == "dependency out of range":
        shutil.rmtree(host.staging / "ansible/mysql")
        lay_out(host.staging, {"ansible.mysql": "4.0.0"})
    elif how == "missing dependency":
        shutil.rmtree(host.staging / "ansible/mysql")
    return None


@pytest.mark.parametrize(
    "how",
    ["symlink", "link out", "link to a link", "hardlink", "fifo", "linked directory", "linked staging path", "edited",
     "wrong version", "dependency out of range", "missing dependency"],
)  # fmt: skip
def test_a_planted_or_wrong_staging_tree_is_refused_and_the_active_runtime_kept(
    host: Host, how: str, tmp_path: Path
) -> None:
    release = host.publish()
    staging = plant(host, how, tmp_path.resolve())
    run = host.run("publish", staging=staging)
    assert run.returncode == 1
    assert "refused" in json.loads(run.stdout)
    assert "the active runtime is unchanged" in run.stderr
    assert host.active() == f"releases/{release}"
    assert host.releases() == {release}  # the refused copy is gone
    assert host.run("check").returncode == 0


def swap(base: int, first: str, second: str) -> bool:
    """renameat2(RENAME_EXCHANGE) where the test runs without it: the same end state."""
    os.rename(second, ".swap", src_dir_fd=base, dst_dir_fd=base)
    os.rename(first, second, src_dir_fd=base, dst_dir_fd=base)
    os.rename(".swap", first, src_dir_fd=base, dst_dir_fd=base)
    return True


@pytest.mark.parametrize("exchange", ["system", "exchanged", "renamed"])
def test_a_publish_moves_the_real_directory_an_earlier_release_installed_into_releases(
    host: Host, exchange: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy = host.base / "collections/ansible_collections"
    shutil.copytree(host.staging, legacy, symlinks=True)  # as ansible-galaxy installed it, links and all
    (host.base / "collections").chmod(0o755)
    assert host.run("check").returncode == 1
    module = load()
    if exchange != "system":  # the system's own: renameat2 on Linux, the two renames elsewhere
        monkeypatch.setattr(module, "exchange", swap if exchange == "exchanged" else lambda *_arguments: False)
    umask = os.umask(0o022)
    try:
        release = module.publish(str(host.base), str(host.staging), PINS)["published"]  # type: ignore[attr-defined]
    finally:
        os.umask(umask)
    assert host.active() == f"releases/{release}"
    assert host.releases() == {release, f"legacy-{release}"}
    assert (host.base / f"releases/legacy-{release}/ansible_collections/community/general/MANIFEST.json").is_file()


class Proxy:
    """The program's view of a module, with some functions replaced."""

    def __init__(self, real: object, **replaced: object) -> None:
        self.__dict__.update(replaced, _real=real)

    def __getattr__(self, name: str) -> object:
        return getattr(self._real, name)


def interrupt(step: str, module: object, monkeypatch: pytest.MonkeyPatch) -> None:
    """Raise KeyboardInterrupt at one step around activation, the way a signal could land there."""

    committed = []

    def rename(source: str, target: str, **descriptors: int) -> None:
        if step == "before the link" and target == "collections":
            raise KeyboardInterrupt
        os.rename(source, target, **descriptors)
        committed.append(target == "collections")
        if (step.startswith("after the link") and target == "collections") or (
            step == "between the legacy renames" and source == "collections"
        ):
            raise KeyboardInterrupt

    def readlink(path: str, **descriptors: int) -> str:
        if step == "after the link, unreadable" and any(committed):  # the cleanup cannot tell what committed
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return os.readlink(path, **descriptors)

    def exchanged(base: int, first: str, second: str) -> bool:
        swap(base, first, second)
        raise KeyboardInterrupt

    def rmtree(*_arguments: object, **_descriptors: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(module, "os", Proxy(os, rename=rename, readlink=readlink))
    if step == "after the exchange":
        monkeypatch.setattr(module, "exchange", exchanged)
    elif step == "between the legacy renames":
        monkeypatch.setattr(module, "exchange", lambda *_arguments: False)
    elif step == "during the prune":
        monkeypatch.setattr(module, "shutil", Proxy(shutil, rmtree=rmtree))


@pytest.mark.parametrize(
    ("step", "lands_on"),
    [("before the link", "old"), ("after the link", "new"), ("after the link, unreadable", "new"),
     ("during the prune", "new"), ("between the legacy renames", "old"), ("after the exchange", "new")],
)  # fmt: skip
def test_an_interrupt_around_activation_leaves_a_complete_runtime_active(
    host: Host, step: str, lands_on: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Whatever the moment, collections names a whole, valid runtime: the one before, or the new one, never neither.
    if "legacy" in step or "exchange" in step:  # #927's real directory, valid as it stands
        shutil.copytree(host.staging, host.base / "collections/ansible_collections")
        (host.base / "collections").chmod(0o755)
        old = "directory"
    else:
        host.publish()
        if step == "during the prune":
            host.publish()  # an older release for the prune to reach
        old = host.active()
    before = host.releases() if (host.base / "releases").is_dir() else set()
    module = load()
    interrupt(step, module, monkeypatch)
    umask = os.umask(0o022)
    try:
        with pytest.raises(KeyboardInterrupt):
            module.publish(str(host.base), str(host.staging), PINS)  # type: ignore[attr-defined]
    finally:
        os.umask(umask)
    new = host.releases() - before - {name for name in host.releases() if name.startswith("legacy-")}
    active = host.active() if (host.base / "collections").is_symlink() else "directory"
    if lands_on == "old":
        assert active == old
        assert new == set(), "the new release is removed"
    else:
        assert [active] == [f"releases/{name}" for name in new]
    assert host.run("check").returncode == 0, host.run("check").stdout
    assert not list(host.base.glob(".collections-*")), "no temporary name is left behind"


@pytest.mark.parametrize(("limit", "value"), [("bytes", 10), ("entries", 10), ("depth", 1), ("path", 20)])
def test_a_staging_tree_past_the_copy_budget_is_refused_and_the_active_runtime_kept(
    host: Host, limit: str, value: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Root's disk and memory are spent only within the budget: plugins/modules/alias.py is 2 deep and 24 long.
    release = host.publish()
    module = load()
    monkeypatch.setitem(module.LIMITS, limit, value)  # type: ignore[attr-defined]
    umask = os.umask(0o022)
    try:
        with pytest.raises(module.RefusedError, match=f"exceed the {limit} limit"):  # type: ignore[attr-defined]
            module.publish(str(host.base), str(host.staging), PINS)  # type: ignore[attr-defined]
    finally:
        os.umask(umask)
    assert host.active() == f"releases/{release}"
    assert host.releases() == {release}


def test_only_the_active_release_and_the_one_before_it_are_kept(host: Host) -> None:
    first, second = host.publish(), host.publish()
    (host.base / "releases/0-stray").write_text("")  # one entry that cannot be removed as a release
    run = host.run("publish")
    assert run.returncode == 0, run.stderr
    third = json.loads(run.stdout)["published"]
    assert host.active() == f"releases/{third}"
    assert host.releases() == {second, third, "0-stray"}  # the stray stays, and the cleanup goes on past it
    assert first not in host.releases()
    assert "0-stray not removed" in run.stderr


@pytest.mark.parametrize("pins", [{"../etc.passwd": "1.0.0"}, {"community.general": "12.6"}, {}, []])
def test_pins_must_name_collections_and_semantic_versions(host: Host, pins: dict[str, str]) -> None:
    # Exit 2 fails the role's check task outright; 1 would send it on to rebuild.
    run = host.run("check", pins=pins)
    assert run.returncode == 2
    assert "--pins" in run.stderr


def load() -> object:
    spec = importlib.util.spec_from_file_location("runtime_collections", PROGRAM)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # a fresh copy each time: @dataclass resolves the class's module through here
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("version", "requirements"),
    [("5.2.1", ">=4.2.1"), ("4.2.0", ">=4.2.1"), ("5.2.1", ">=4.2.1,<5.0.0"), ("5.2.1", "*"), ("5.2.1", "5.2.1"),
     ("5.2.1", "!=5.2.1"), ("1.0.0-beta.1", ">=1.0.0"), ("1.0.0", ">1.0.0-rc.1"), ("1.0.0-rc.2", ">1.0.0-rc.10"),
     ("4.2.1", ">=4.2"), ("4.2.1", "<4.2.1"), ("4.2.1", "<=4.2.1"), ("2.0.0", ">=1.0.0,!=2.0.0")],
)  # fmt: skip
def test_dependency_ranges_are_judged_as_ansible_judges_them(version: str, requirements: str) -> None:
    assert load().meets(version, requirements) is meets_requirements(version, requirements)  # type: ignore[attr-defined]


@pytest.mark.parametrize("requirements", [">=banana", ">=1.0.0,<two", None])
def test_a_range_that_cannot_be_read_is_refused(requirements: object) -> None:
    module = load()
    with pytest.raises(module.RefusedError):  # type: ignore[attr-defined]
        module.meets("1.0.0", requirements)  # type: ignore[attr-defined]
