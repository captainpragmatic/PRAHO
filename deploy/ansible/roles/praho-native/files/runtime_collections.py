#!/usr/bin/env python3
"""Check and publish the Platform's runtime Ansible collections as root, from the tree the project user installed.

The native role installs this from the controller and runs it with the system Python, never from the release:

  check   --base DIR --pins JSON                 exit 0 when the active runtime holds the pins, 1 when it does not
  publish --base DIR --pins JSON --staging DIR   copy, validate and activate a new runtime; on any failure exit 1
                                                 with the active runtime left as it was

BASE/collections is a link to BASE/releases/<id>, or #927's real directory until the first publish moves it into
releases. publish opens the staging tree one component at a time without following links and copies the pinned
collections and their declared dependencies into a new release, as new root-owned files (0644) and directories
(0755). A link ansible-galaxy kept inside a collection (LICENSES, tests) becomes a copy of the file it names, when
that file is in the same collection and reached through no other link. Anything else is refused: any other link,
devices, FIFOs, sockets, a file with a second hard link, an entry the staging owner does not own. Then it validates
the copy, never the staging tree, and only then moves the link. A valid collection is exactly what its FILES.json lists, every hash matching, with the FILES.json hash its
MANIFEST.json records, the pinned version and every declared dependency in range. Only the active release and the
one before it are kept.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import operator
import os
import re
import secrets
import shutil
import stat
import sys
import time
from collections.abc import Callable, Iterator

NAME = re.compile(r"[a-z0-9_]+\.[a-z0-9_]+\Z")
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\Z")
RELEASE = re.compile(r"releases/((?:legacy-)?\d{8}T\d{6}Z-[0-9a-f]{8})\Z")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
METADATA = {"MANIFEST.json", "FILES.json"}
# Ansible's dependency operators (ansible.galaxy.dependency_resolution.versioning.meets_requirements).
OPERATORS: dict[str, Callable[[object, object], bool]] = {
    ">=": operator.ge, "<=": operator.le, "==": operator.eq, "!=": operator.ne,
    ">": operator.gt, "<": operator.lt, "=": operator.eq,
}  # fmt: skip


class RefusedError(Exception):
    """The tree is not a safe, complete copy of the pins; the message says why."""


def version_key(text: object) -> tuple[tuple[int, ...], tuple[object, ...]]:
    """Order semantic versions as Galaxy does: a prerelease before its release, numeric identifiers first."""
    match = VERSION.match(text) if isinstance(text, str) else None
    if match is None:
        raise RefusedError(f"{text!r} is not a semantic version")
    major, minor, patch, prerelease = match.groups()
    if prerelease is None:
        return (int(major), int(minor), int(patch)), (1,)
    parts = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in prerelease.split("."))
    return (int(major), int(minor), int(patch)), (0, *parts)


def meets(version: str, requirements: object) -> bool:
    """True when version satisfies every comma-separated clause; an unparseable clause is refused, never ignored."""
    if not isinstance(requirements, str):
        raise RefusedError(f"{requirements!r} is not a version range")
    for clause in (part.strip() for part in requirements.split(",")):
        symbol = next((symbol for symbol in OPERATORS if clause.startswith(symbol)), "")
        wanted = clause[len(symbol) :].strip()
        if wanted == "*":
            continue
        if re.fullmatch(r"\d+(\.\d+)?", wanted):  # Ansible reads 4.2 as 4.2.0
            wanted += ".0" * (2 - wanted.count("."))
        if not OPERATORS[symbol or "=="](version_key(version), version_key(wanted)):
            return False
    return True


def open_path(path: str) -> int:
    """Open a directory from / one component at a time, following no link anywhere on the way."""
    if not os.path.isabs(path) or os.path.normpath(path) != path or path == "/":
        raise RefusedError(f"{path!r} is not an absolute, normal path")
    fd = os.open("/", DIRECTORY)
    for part in path.strip("/").split("/"):
        try:
            child = os.open(part, DIRECTORY, dir_fd=fd)
        except OSError as error:
            raise RefusedError(f"{path}: cannot open {part}, following no link ({error.strerror})") from None
        finally:
            os.close(fd)
        fd = child
    return fd


def opened(directory: int, name: str, owner: int, where: str, *, root_owned: bool) -> tuple[os.stat_result, int]:
    """Open one entry without following a link: a directory or a single-link regular file of owner, nothing else.

    A root-owned tree must also be writable by no one else. The open entry must still be the inode the check saw,
    so a swap in between refuses rather than redirects.
    """
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        raise RefusedError(f"{where}/{name} is missing") from None
    folder = stat.S_ISDIR(info.st_mode)
    if not folder and not stat.S_ISREG(info.st_mode):
        raise RefusedError(f"{where}/{name} is not a directory or a regular file")
    if info.st_uid != owner or (not folder and info.st_nlink != 1):
        raise RefusedError(f"{where}/{name} has owner {info.st_uid} and {info.st_nlink} links, not {owner} and 1")
    if root_owned and info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise RefusedError(f"{where}/{name} is writable by others")
    fd = os.open(name, DIRECTORY if folder else FILE, dir_fd=directory)
    now = os.fstat(fd)
    if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
        os.close(fd)
        raise RefusedError(f"{where}/{name} changed while it was read")
    return info, fd


def entries(directory: int, owner: int, where: str, *, root_owned: bool) -> Iterator[tuple[str, bool, int]]:
    """Each entry of an open directory, opened as opened() does: (name, is a directory, fd the caller closes)."""
    for name in sorted(os.listdir(directory)):
        info, fd = opened(directory, name, owner, where, root_owned=root_owned)
        yield name, stat.S_ISDIR(info.st_mode), fd


def subdirectory(parent: int, name: str, owner: int, where: str, *, root_owned: bool) -> int:
    info, fd = opened(parent, name, owner, where, root_owned=root_owned)
    if not stat.S_ISDIR(info.st_mode):
        os.close(fd)
        raise RefusedError(f"{where}/{name} is not a directory")
    return fd


def linked(collection: int, path: list[str], link: str, owner: int, where: str) -> int:
    """Open the regular file a link inside a collection names, as ansible-galaxy keeps such links (LICENSES, tests).

    The target is resolved by name within the collection and opened without following any link, so a link that leaves
    the collection, is absolute, or reaches a link or a directory is refused.
    """
    resolved: list[str] = []
    for part in [*path[:-1], *link.split("/")]:
        if link.startswith("/") or (part == ".." and not resolved):
            raise RefusedError(f"{where}/{path[-1]} links outside the collection")
        if part == "..":
            resolved.pop()
        elif part not in ("", "."):
            resolved.append(part)
    if not resolved:
        raise RefusedError(f"{where}/{path[-1]} links to the collection itself")
    fd = os.dup(collection)
    try:
        for part in resolved[:-1]:
            try:
                child = os.open(part, DIRECTORY, dir_fd=fd)
            except OSError as error:
                raise RefusedError(f"{where}/{path[-1]} links through {part} ({error.strerror})") from None
            os.close(fd)
            fd = child
        info, target = opened(fd, resolved[-1], owner, where, root_owned=False)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(target)
        raise RefusedError(f"{where}/{path[-1]} links to a directory")
    return target


def copy_tree(source: int, target: int, owner: int, where: str, collection: tuple[int, list[str]]) -> None:
    """Copy an open directory into an open, empty one as new entries of the running user, links as their content.

    collection is the collection's open staging root and the path to this directory from it.
    """
    root, path = collection
    for name in sorted(os.listdir(source)):
        info = os.stat(name, dir_fd=source, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode) and info.st_uid == owner:
            folder, fd = False, linked(root, [*path, name], os.readlink(name, dir_fd=source), owner, where)
        else:
            info, fd = opened(source, name, owner, where, root_owned=False)
            folder = stat.S_ISDIR(info.st_mode)
        try:
            if folder:
                os.mkdir(name, 0o755, dir_fd=target)
                child = os.open(name, DIRECTORY, dir_fd=target)
                try:
                    os.fchmod(child, 0o755)
                    copy_tree(fd, child, owner, f"{where}/{name}", (root, [*path, name]))
                finally:
                    os.close(child)
            else:
                with (
                    os.fdopen(os.dup(fd), "rb") as content,
                    os.fdopen(os.open(name, CREATE, 0o644, dir_fd=target), "wb") as copy,
                ):
                    os.fchmod(copy.fileno(), 0o644)
                    shutil.copyfileobj(content, copy)
        finally:
            os.close(fd)


def digests(directory: int, owner: int, where: str, prefix: str = "") -> dict[str, str | None]:
    """Every entry under an open root-owned directory: None for a directory, the sha256 of a file's content."""
    found: dict[str, str | None] = {}
    for name, folder, fd in entries(directory, owner, where, root_owned=True):
        try:
            if folder:
                found[prefix + name] = None
                found.update(digests(fd, owner, f"{where}/{name}", f"{prefix}{name}/"))
            else:
                with os.fdopen(os.dup(fd), "rb") as content:
                    found[prefix + name] = hashlib.file_digest(content, "sha256").hexdigest()
        finally:
            os.close(fd)
    return found


def read_json(directory: int, name: str) -> dict[str, object]:
    with os.fdopen(os.open(name, FILE, dir_fd=directory), "rb") as content:
        loaded = json.loads(content.read())
    if not isinstance(loaded, dict):
        raise RefusedError(f"{name} is not a JSON object")
    return loaded


def inspect(root: int, collection: str, where: str) -> tuple[str, dict[str, object]]:
    """Validate one collection of an open root-owned ansible_collections; return its version and dependencies."""
    uid = os.geteuid()
    namespace, name = collection.split(".")
    space = subdirectory(root, namespace, uid, where, root_owned=True)
    try:
        folder = subdirectory(space, name, uid, f"{where}/{namespace}", root_owned=True)
    finally:
        os.close(space)
    where = f"{where}/{namespace}/{name}"
    try:
        found = digests(folder, uid, where)
        manifest = read_json(folder, "MANIFEST.json")
        listing = read_json(folder, "FILES.json")
    finally:
        os.close(folder)
    info, recorded = manifest["collection_info"], manifest["file_manifest_file"]
    if not isinstance(info, dict) or not isinstance(recorded, dict) or not isinstance(listing["files"], list):
        raise RefusedError(f"{where}: MANIFEST.json or FILES.json is malformed")
    if (info["namespace"], info["name"]) != (namespace, name):
        raise RefusedError(f"{where}: MANIFEST.json names {info['namespace']}.{info['name']}")
    if (recorded["name"], recorded["chksum_type"], recorded["chksum_sha256"]) != (
        "FILES.json", "sha256", found.get("FILES.json")
    ):  # fmt: skip
        raise RefusedError(f"{where}: FILES.json differs from the hash MANIFEST.json records")
    listed: dict[str, str | None] = {}
    for item in listing["files"]:
        if item["ftype"] not in ("file", "dir") or (item["ftype"] == "file" and item["chksum_type"] != "sha256"):
            raise RefusedError(f"{where}/{item['name']}: FILES.json lists no directory or sha256-hashed file")
        listed[item["name"]] = item["chksum_sha256"] if item["ftype"] == "file" else None
    listed.pop(".", None)
    present = {path: digest for path, digest in found.items() if path not in METADATA}
    for path in sorted(set(listed) | set(present)):
        if path not in present or path not in listed or present[path] != listed[path]:
            state = "missing" if path not in present else "not listed" if path not in listed else "changed"
            raise RefusedError(f"{where}/{path} is {state}, against FILES.json")
    dependencies = info.get("dependencies") or {}
    if not isinstance(dependencies, dict) or not all(
        isinstance(name, str) and NAME.match(name) for name in dependencies
    ):
        raise RefusedError(f"{where}: MANIFEST.json declares malformed dependencies")
    return str(info["version"]), dependencies


def validate(root: int, pins: dict[str, str], where: str) -> list[str]:
    """What keeps an open root-owned ansible_collections from holding the pins and their dependencies."""
    problems: list[str] = []
    versions: dict[str, str | None] = {}
    queue: list[tuple[str, object]] = [(collection, "*") for collection in pins]
    while queue:
        collection, wanted = queue.pop(0)
        if collection not in versions:
            try:
                versions[collection], dependencies = inspect(root, collection, where)
            except (OSError, ValueError, KeyError, TypeError, RefusedError) as error:
                versions[collection] = None
                problems.append(f"{collection}: {error}")
                continue
            if collection in pins and versions[collection] != pins[collection]:
                problems.append(f"{collection} is {versions[collection]}, pinned {pins[collection]}")
            queue += list(dependencies.items())
        version = versions[collection]
        try:
            if version is not None and not meets(version, wanted):
                problems.append(f"{collection} {version} does not meet {wanted}")
        except RefusedError as error:
            problems.append(f"{collection}: {error}")
    return problems


def active(base: int) -> tuple[str | None, int]:
    """The release BASE/collections points at (None for #927's real directory), and its open ansible_collections."""
    info = os.stat("collections", dir_fd=base, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode):
        match = RELEASE.match(os.readlink("collections", dir_fd=base))
        if match is None:
            raise RefusedError("collections points outside releases")
        releases = os.open("releases", DIRECTORY, dir_fd=base)
        try:
            folder = os.open(match[1], DIRECTORY, dir_fd=releases)
        finally:
            os.close(releases)
        release: str | None = match[1]
    else:
        folder, release = os.open("collections", DIRECTORY, dir_fd=base), None
    try:
        return release, os.open("ansible_collections", DIRECTORY, dir_fd=folder)
    finally:
        os.close(folder)


def open_base(path: str) -> int:
    base = open_path(path)
    info = os.fstat(base)
    if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        os.close(base)
        raise RefusedError(f"{path} is not owned by uid {os.geteuid()} alone")
    return base


def check(path: str, pins: dict[str, str]) -> dict[str, object]:
    base = open_base(path)
    try:
        release, root = active(base)
    except (OSError, RefusedError) as error:
        return {"valid": False, "problems": [f"no active runtime: {error}"]}
    finally:
        os.close(base)
    try:
        problems = validate(root, pins, f"{path}/collections/ansible_collections")
    finally:
        os.close(root)
    return {"valid": not problems, "release": release, "problems": problems}


def copy_collection(source: int, root: int, collection: str, owner: int, staging: str) -> list[str]:
    """Copy one staged collection into the open new ansible_collections; return what its copy says it depends on."""
    namespace, name = collection.split(".")
    space = subdirectory(source, namespace, owner, staging, root_owned=False)
    try:
        folder = subdirectory(space, name, owner, f"{staging}/{namespace}", root_owned=False)
    finally:
        os.close(space)
    try:
        with contextlib.suppress(FileExistsError):
            os.mkdir(namespace, 0o755, dir_fd=root)
        target = os.open(namespace, DIRECTORY, dir_fd=root)
        try:
            os.mkdir(name, 0o755, dir_fd=target)
            copy = os.open(name, DIRECTORY, dir_fd=target)
        finally:
            os.close(target)
        try:
            copy_tree(folder, copy, owner, f"{staging}/{namespace}/{name}", (folder, []))
            declared = read_json(copy, "MANIFEST.json")["collection_info"]
        finally:
            os.close(copy)
    finally:
        os.close(folder)
    dependencies = declared.get("dependencies") if isinstance(declared, dict) else None
    return [name for name in dependencies or {} if isinstance(name, str) and NAME.match(name)]


def build(releases: int, release: str, source: int, pins: dict[str, str], where: dict[str, str]) -> None:
    """Fill releases/<release> with the pins and their dependencies from the staging tree, then validate the copy."""
    owner = os.fstat(source).st_uid  # who installed the staging tree; everything in it must be theirs
    folder = os.open(release, DIRECTORY, dir_fd=releases)
    try:
        os.mkdir("ansible_collections", 0o755, dir_fd=folder)
        root = os.open("ansible_collections", DIRECTORY, dir_fd=folder)
    finally:
        os.close(folder)
    try:
        queue, copied = list(pins), set()
        while queue:  # the pins, then whatever the copies declare they depend on
            collection = queue.pop(0)
            if collection not in copied:
                copied.add(collection)
                queue += copy_collection(source, root, collection, owner, where["staging"])
        problems = validate(root, pins, f"{where['base']}/releases/{release}/ansible_collections")
    finally:
        os.close(root)
    if problems:
        raise RefusedError("; ".join(problems))


def publish(path: str, staging: str, pins: dict[str, str]) -> dict[str, object]:
    os.umask(0o022)
    base = open_base(path)
    source = open_path(staging)
    release = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(4)
    with contextlib.suppress(FileExistsError):
        os.mkdir("releases", 0o755, dir_fd=base)
    releases = os.open("releases", DIRECTORY, dir_fd=base)
    os.mkdir(release, 0o755, dir_fd=releases)
    try:
        build(releases, release, source, pins, {"base": path, "staging": staging})
        os.sync()  # the content is on disk before any reader can reach it through the link
        previous = activate(base, release)
    except BaseException:
        shutil.rmtree(release, dir_fd=releases)
        raise
    finally:
        os.close(source)
    for name in os.listdir(releases):  # the runtime is published: a release left behind only costs space
        if name not in {release, previous}:
            try:
                shutil.rmtree(name, dir_fd=releases)
            except OSError as error:
                print(f"⚠️ [Ansible] Old runtime collections {name} not removed: {error}", file=sys.stderr)
    os.close(releases)
    os.close(base)
    return {"published": release, "previous": previous}


def activate(base: int, release: str) -> str | None:
    """Swap BASE/collections to the release in one rename; return the release it showed before, if any."""
    link = f".collections-{release}"
    os.symlink(f"releases/{release}", link, dir_fd=base)
    previous, moved = None, False
    try:
        info = os.stat("collections", dir_fd=base, follow_symlinks=False)
    except FileNotFoundError:
        info = None
    if info is not None and stat.S_ISLNK(info.st_mode):
        match = RELEASE.match(os.readlink("collections", dir_fd=base))
        previous = match[1] if match else None
    elif info is not None and stat.S_ISDIR(info.st_mode):  # #927's real directory: a moment without a runtime, once
        previous, moved = f"legacy-{release}", True
        os.rename("collections", f"releases/{previous}", src_dir_fd=base, dst_dir_fd=base)
    try:
        os.rename(link, "collections", src_dir_fd=base, dst_dir_fd=base)
    except BaseException:
        os.unlink(link, dir_fd=base)
        if moved:
            os.rename(f"releases/{previous}", "collections", src_dir_fd=base, dst_dir_fd=base)
        raise
    return previous


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=["check", "publish"])
    parser.add_argument("--base", required=True)
    parser.add_argument("--pins", required=True, help='JSON: {"namespace.name": "version", ...}')
    parser.add_argument("--staging", help="publish: the project user's ansible_collections directory")
    arguments = parser.parse_args(argv)
    try:
        pins = json.loads(arguments.pins)
    except ValueError:
        pins = None
    if not isinstance(pins, dict) or not pins:
        parser.error("--pins must be a non-empty JSON object")
    for collection, version in pins.items():
        if not NAME.match(collection) or not isinstance(version, str) or not VERSION.match(version):
            parser.error(f"--pins: {collection!r}: {version!r} is not a collection name and a semantic version")
    try:
        if arguments.action == "check":
            result = check(arguments.base, pins)
        elif arguments.staging is None:
            parser.error("publish needs --staging")
        else:
            result = publish(arguments.base, arguments.staging, pins)
    except (OSError, ValueError, KeyError, TypeError, RefusedError) as error:
        print(json.dumps({"refused": str(error)}))
        outcome = "not checked" if arguments.action == "check" else "not published, the active runtime is unchanged"
        print(f"🔥 [Ansible] Runtime collections {outcome}: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0 if result.get("valid", True) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
