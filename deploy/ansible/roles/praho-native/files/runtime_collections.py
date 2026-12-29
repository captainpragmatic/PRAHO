#!/usr/bin/env python3
"""Check and publish the Platform's runtime Ansible collections as root, from the tree the project user installed.

The native role installs this from the controller and runs it with the system Python, never from the release:

  check   --base DIR --pins JSON                 exit 0 when the active runtime holds the pins, 1 when it does not
  publish --base DIR --pins JSON --staging DIR   copy, validate and activate a new runtime; on any failure exit 1
                                                 with the active runtime left as it was

BASE/collections is a link to BASE/releases/<id>, or #927's real directory until the first publish moves it into
releases. publish opens the staging tree one component at a time without following links and copies the pinned
collections and their declared dependencies into a new release, as new root-owned files (0644) and directories
(0755), within a byte and entry budget. A link ansible-galaxy kept inside a collection (LICENSES, tests) becomes a
copy of the file it names, when that file is in the same collection and reached through no other link. Anything
else is refused: any other link, devices, FIFOs, sockets, a file with a second hard link, an entry the staging owner
does not own. Then it validates the copy, never the staging tree, and only then moves the link: in one exchange
where Linux allows it. A valid runtime is owned by root, writable by no one else and readable by the services; each
collection is exactly what its FILES.json lists, every hash matching, with the FILES.json hash its MANIFEST.json
records, the pinned version and every declared dependency in range. Only the active release and the one before it
are kept.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import errno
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
from collections.abc import Callable
from dataclasses import dataclass

NAME = re.compile(r"[a-z0-9_]+\.[a-z0-9_]+\Z")
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\Z")
RELEASE = re.compile(r"releases/((?:legacy-)?\d{8}T\d{6}Z-[0-9a-f]{8})\Z")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
METADATA = {"MANIFEST.json", "FILES.json"}
# Far above what the pins hold (about 40 MiB in 5,000 entries, 10 directories deep, paths under 200 characters); a
# staging tree past any of them is refused while it is copied, before it can cost root's disk or memory.
LIMITS = {"bytes": 256 << 20, "entries": 50_000, "depth": 32, "path": 1024, "metadata": 16 << 20}
RENAME_EXCHANGE = 2  # renameat2(2), linux/fs.h
# What the Platform's services, not root, need to load the runtime: read files, read and search directories.
READABLE = {"file": 0o444, "directory": 0o555}
# Ansible's dependency operators (ansible.galaxy.dependency_resolution.versioning.meets_requirements).
OPERATORS: dict[str, Callable[[object, object], bool]] = {
    ">=": operator.ge, "<=": operator.le, "==": operator.eq, "!=": operator.ne,
    ">": operator.gt, "<": operator.lt, "=": operator.eq,
}  # fmt: skip


class RefusedError(Exception):
    """The tree is not a safe, complete copy of the pins; the message says why."""


@dataclass
class Staging:
    """One staged collection being copied: its open root, its owner, where it is, and what the copy may still use."""

    root: int
    owner: int
    where: str
    budget: dict[str, int]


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

    A root-owned entry must also be writable by no one else and readable (a directory searchable) by the services.
    The open entry must still be the inode the check saw, so a swap in between refuses rather than redirects.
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
    readable = READABLE["directory" if folder else "file"]
    if root_owned and (info.st_mode & 0o022 or info.st_mode & readable != readable):
        raise RefusedError(f"{where}/{name} has mode {info.st_mode & 0o7777:o}: writable by others or unreadable")
    fd = os.open(name, DIRECTORY if folder else FILE, dir_fd=directory)
    now = os.fstat(fd)
    if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
        os.close(fd)
        raise RefusedError(f"{where}/{name} changed while it was read")
    return info, fd


def subdirectory(parent: int, name: str, owner: int, where: str, *, root_owned: bool) -> int:
    info, fd = opened(parent, name, owner, where, root_owned=root_owned)
    if not stat.S_ISDIR(info.st_mode):
        os.close(fd)
        raise RefusedError(f"{where}/{name} is not a directory")
    return fd


def linked(staging: Staging, path: list[str], link: str) -> int:
    """Open the regular file a link inside a collection names, as ansible-galaxy keeps such links (LICENSES, tests).

    The target is resolved by name within the collection and opened without following any link, so a link that leaves
    the collection, is absolute, or reaches a link or a directory is refused.
    """
    where = "/".join([staging.where, *path])
    resolved: list[str] = []
    for part in [*path[:-1], *link.split("/")]:
        if link.startswith("/") or (part == ".." and not resolved):
            raise RefusedError(f"{where} links outside the collection")
        if part == "..":
            resolved.pop()
        elif part not in ("", "."):
            resolved.append(part)
    if not resolved:
        raise RefusedError(f"{where} links to the collection itself")
    fd = os.dup(staging.root)
    try:
        for part in resolved[:-1]:
            try:
                child = os.open(part, DIRECTORY, dir_fd=fd)
            except OSError as error:
                raise RefusedError(f"{where} links through {part} ({error.strerror})") from None
            os.close(fd)
            fd = child
        info, target = opened(fd, resolved[-1], staging.owner, where, root_owned=False)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(target)
        raise RefusedError(f"{where} links to a directory")
    return target


def copy_file(source: int, target: int, name: str, staging: Staging) -> None:
    with (
        os.fdopen(os.dup(source), "rb") as content,
        os.fdopen(os.open(name, CREATE, 0o644, dir_fd=target), "wb") as copy,
    ):
        os.fchmod(copy.fileno(), 0o644)
        while chunk := content.read(1 << 20):  # counted as read, so a file growing or sparse meets the same budget
            staging.budget["bytes"] -= len(chunk)
            if staging.budget["bytes"] < 0:
                raise RefusedError(
                    f"{staging.where}: the staged collections exceed the bytes limit ({LIMITS['bytes']})"
                )
            copy.write(chunk)


def charge(staging: Staging, path: list[str], name: str) -> bool:
    """Count one staged entry against the budget; refuse it past the entries or path limit."""
    staging.budget["entries"] -= 1
    for limit, over in (
        ("entries", staging.budget["entries"] < 0),
        ("path", len("/".join([*path, name])) > LIMITS["path"]),
    ):
        if over:
            raise RefusedError(f"{staging.where}: the staged collections exceed the {limit} limit ({LIMITS[limit]})")
    return True


def copy_tree(source: int, target: int, staging: Staging, path: list[str]) -> None:
    """Copy an open directory of the collection, at path within it, into an open empty one: links as their content."""
    where = "/".join([staging.where, *path])
    if len(path) > LIMITS["depth"]:
        raise RefusedError(f"{where}: the staged collections exceed the depth limit ({LIMITS['depth']})")
    with os.scandir(source) as listing:  # one entry at a time, each charged before the next is read
        names = [entry.name for entry in listing if charge(staging, path, entry.name)]
    for name in names:
        info = os.stat(name, dir_fd=source, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode) and info.st_uid == staging.owner:
            folder, fd = False, linked(staging, [*path, name], os.readlink(name, dir_fd=source))
        else:
            info, fd = opened(source, name, staging.owner, where, root_owned=False)
            folder = stat.S_ISDIR(info.st_mode)
        try:
            if not folder:
                copy_file(fd, target, name, staging)
                continue
            os.mkdir(name, 0o755, dir_fd=target)
            child = os.open(name, DIRECTORY, dir_fd=target)
            try:
                os.fchmod(child, 0o755)
                copy_tree(fd, child, staging, [*path, name])
            finally:
                os.close(child)
        finally:
            os.close(fd)


def digests(directory: int, where: str, prefix: str = "") -> dict[str, str | None]:
    """Every entry under an open root-owned directory: None for a directory, the sha256 of a file's content."""
    found: dict[str, str | None] = {}
    for name in sorted(os.listdir(directory)):
        info, fd = opened(directory, name, os.geteuid(), where, root_owned=True)
        try:
            if stat.S_ISDIR(info.st_mode):
                found[prefix + name] = None
                found.update(digests(fd, f"{where}/{name}", f"{prefix}{name}/"))
            else:
                with os.fdopen(os.dup(fd), "rb") as content:
                    found[prefix + name] = hashlib.file_digest(content, "sha256").hexdigest()
        finally:
            os.close(fd)
    return found


def read_json(directory: int, name: str) -> dict[str, object]:
    with os.fdopen(os.open(name, FILE, dir_fd=directory), "rb") as content:
        data = content.read(LIMITS["metadata"] + 1)
    if len(data) > LIMITS["metadata"]:
        raise RefusedError(f"{name} is larger than {LIMITS['metadata']} bytes")
    loaded = json.loads(data)
    if not isinstance(loaded, dict):
        raise RefusedError(f"{name} is not a JSON object")
    return loaded


def inspect(root: int, collection: str, where: str) -> tuple[str, dict[str, object]]:
    """Validate one collection of an open root-owned ansible_collections; return its version and dependencies."""
    namespace, name = collection.split(".")
    space = subdirectory(root, namespace, os.geteuid(), where, root_owned=True)
    try:
        folder = subdirectory(space, name, os.geteuid(), f"{where}/{namespace}", root_owned=True)
    finally:
        os.close(space)
    where = f"{where}/{namespace}/{name}"
    try:
        found = digests(folder, where)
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
    if not isinstance(dependencies, dict) or not all(isinstance(key, str) and NAME.match(key) for key in dependencies):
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


def active(base: int, where: str) -> tuple[str | None, int]:
    """The release BASE/collections points at (None for #927's real directory), and its open ansible_collections."""
    uid = os.geteuid()
    if stat.S_ISLNK(os.stat("collections", dir_fd=base, follow_symlinks=False).st_mode):
        match = RELEASE.match(os.readlink("collections", dir_fd=base))
        if match is None:
            raise RefusedError(f"{where}/collections points outside releases")
        releases = subdirectory(base, "releases", uid, where, root_owned=True)
        try:
            folder = subdirectory(releases, match[1], uid, f"{where}/releases", root_owned=True)
        finally:
            os.close(releases)
        release: str | None = match[1]
    else:
        folder, release = subdirectory(base, "collections", uid, where, root_owned=True), None
    try:
        return release, subdirectory(folder, "ansible_collections", uid, f"{where}/collections", root_owned=True)
    finally:
        os.close(folder)


def open_base(path: str) -> int:
    base = open_path(path)
    info = os.fstat(base)
    if (
        info.st_uid != os.geteuid()
        or info.st_mode & 0o022
        or info.st_mode & READABLE["directory"] != READABLE["directory"]
    ):
        os.close(base)
        raise RefusedError(f"{path} is not a directory of uid {os.geteuid()} alone that the services can search")
    return base


def check(path: str, pins: dict[str, str]) -> dict[str, object]:
    base = open_base(path)
    try:
        release, root = active(base, path)
    except (OSError, RefusedError) as error:
        return {"valid": False, "problems": [f"no active runtime: {error}"]}
    finally:
        os.close(base)
    try:
        problems = validate(root, pins, f"{path}/collections/ansible_collections")
    finally:
        os.close(root)
    return {"valid": not problems, "release": release, "problems": problems}


def copy_collection(source: int, root: int, collection: str, staging: Staging) -> list[str]:
    """Copy one staged collection into the open new ansible_collections; return what its copy says it depends on."""
    namespace, name = collection.split(".")
    space = subdirectory(source, namespace, staging.owner, staging.where, root_owned=False)
    try:
        folder = subdirectory(space, name, staging.owner, f"{staging.where}/{namespace}", root_owned=False)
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
            where = f"{staging.where}/{namespace}/{name}"
            copy_tree(folder, copy, Staging(folder, staging.owner, where, staging.budget), [])
            declared = read_json(copy, "MANIFEST.json")["collection_info"]
        finally:
            os.close(copy)
    finally:
        os.close(folder)
    dependencies = declared.get("dependencies") if isinstance(declared, dict) else None
    return [key for key in dependencies or {} if isinstance(key, str) and NAME.match(key)]


def build(releases: int, release: str, source: int, pins: dict[str, str], where: dict[str, str]) -> None:
    """Fill releases/<release> with the pins and their dependencies from the staging tree, then validate the copy."""
    # Whoever installed the staging tree owns everything in it.
    staging = Staging(source, os.fstat(source).st_uid, where["staging"], {"bytes": LIMITS["bytes"]})
    staging.budget["entries"] = LIMITS["entries"]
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
                queue += copy_collection(source, root, collection, staging)
        problems = validate(root, pins, f"{where['base']}/releases/{release}/ansible_collections")
    finally:
        os.close(root)
    if problems:
        raise RefusedError("; ".join(problems))


def exchange(base: int, first: str, second: str) -> bool:
    """Swap two names in one step (Linux renameat2); False where the system or the filesystem cannot."""
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        return False
    if renameat2(base, first.encode(), base, second.encode(), RENAME_EXCHANGE) == 0:
        return True
    error = ctypes.get_errno()
    if error in {errno.ENOSYS, errno.EINVAL, errno.ENOTSUP}:
        return False
    raise OSError(error, os.strerror(error))


def activate(base: int, release: str) -> str | None:
    """Point BASE/collections at the release in one step; return the release it showed before, if any.

    On any exception, an interrupt included, the caller's settle() decides from the link itself whether this
    committed, so nothing here undoes its own steps.
    """
    link = f".collections-{release}"
    os.symlink(f"releases/{release}", link, dir_fd=base)
    try:
        info: os.stat_result | None = os.stat("collections", dir_fd=base, follow_symlinks=False)
    except FileNotFoundError:
        info = None
    previous = None
    if info is not None and stat.S_ISLNK(info.st_mode):
        match = RELEASE.match(os.readlink("collections", dir_fd=base))
        previous = match[1] if match else None
    elif info is not None and stat.S_ISDIR(info.st_mode):  # #927's real directory: keep it as a release
        previous = f"legacy-{release}"
        if exchange(base, link, "collections"):  # the link is in place, and its old name holds the directory
            try:
                os.rename(link, f"releases/{previous}", src_dir_fd=base, dst_dir_fd=base)
            except OSError as error:
                print(f"⚠️ [Ansible] #927's runtime directory stays at {link}: {error}", file=sys.stderr)
                return None
            return previous
        os.rename("collections", f"releases/{previous}", src_dir_fd=base, dst_dir_fd=base)  # a moment without one
    os.rename(link, "collections", src_dir_fd=base, dst_dir_fd=base)
    return previous


def settle(base: int, releases: int, release: str) -> None:
    """After a failed or interrupted publish, leave BASE/collections naming a whole runtime.

    When the link already names the new release, activation committed: keep it, and file #927's directory if an
    exchange left it under the temporary name. Otherwise put #927's directory back if it was moved out, drop the
    temporary link and remove the new release.
    """
    link, legacy = f".collections-{release}", f"legacy-{release}"
    try:
        committed = os.readlink("collections", dir_fd=base) == f"releases/{release}"
    except OSError as error:
        if error.errno not in {errno.ENOENT, errno.EINVAL}:  # unreadable: whether it committed is unknown
            print(f"⚠️ [Ansible] {link} and release {release} kept: collections unreadable ({error})", file=sys.stderr)
            return
        committed = False  # missing, or #927's real directory
    if committed:
        with contextlib.suppress(OSError):
            if stat.S_ISDIR(os.stat(link, dir_fd=base, follow_symlinks=False).st_mode):
                os.rename(link, f"releases/{legacy}", src_dir_fd=base, dst_dir_fd=base)
        return
    with contextlib.suppress(FileNotFoundError):
        os.stat("collections", dir_fd=base, follow_symlinks=False)
        legacy = ""  # collections is still there: nothing was moved out
    if legacy:
        with contextlib.suppress(FileNotFoundError):
            os.rename(f"releases/{legacy}", "collections", src_dir_fd=base, dst_dir_fd=base)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(link, dir_fd=base)
    shutil.rmtree(release, dir_fd=releases)


def publish(path: str, staging: str, pins: dict[str, str]) -> dict[str, object]:
    os.umask(0o022)
    base = open_base(path)
    source = open_path(staging)
    release = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(4)
    with contextlib.suppress(FileExistsError):
        os.mkdir("releases", 0o755, dir_fd=base)
    releases = subdirectory(base, "releases", os.geteuid(), path, root_owned=True)
    os.mkdir(release, 0o755, dir_fd=releases)
    try:
        build(releases, release, source, pins, {"base": path, "staging": staging})
        os.sync()  # the content is on disk before any reader can reach it through the link
        previous = activate(base, release)
    except BaseException:  # an interrupt takes this path too
        settle(base, releases, release)
        raise
    finally:
        os.close(source)
    try:  # published: a release left behind only costs space
        for name in sorted(set(os.listdir(releases)) - {release, str(previous)}):
            try:
                shutil.rmtree(name, dir_fd=releases)
            except OSError as error:
                print(f"⚠️ [Ansible] Old runtime collections {name} not removed: {error}", file=sys.stderr)
    except OSError as error:
        print(f"⚠️ [Ansible] Old runtime collections not listed: {error}", file=sys.stderr)
    os.close(releases)
    os.close(base)
    return {"published": release, "previous": previous}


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
    except (OSError, ValueError, KeyError, TypeError, RecursionError, RefusedError) as error:
        print(json.dumps({"refused": str(error)}))
        outcome = "not checked" if arguments.action == "check" else "not published, the active runtime is unchanged"
        print(f"🔥 [Ansible] Runtime collections {outcome}: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0 if result.get("valid", True) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
