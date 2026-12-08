#!/usr/bin/env python3
"""Refuse a CrowdSec gateway key that anyone but root and the Platform group could read or replace.

The key carries the gateway's mutation authority whatever Platform's feature flags say. The layout
is /etc/praho (root, 0755) / keys (root:<platform group>, 0750) / crowdsec (root:<platform group>,
0640): every parent is root-owned and writable by no one else, and the Portal user must not be in
the Platform group, which is the only boundary between the Portal and the key.
"""

from __future__ import annotations

import argparse
import errno
import grp
import os
import pwd
import stat
import sys
from pathlib import Path

KEY_MODE = 0o640
# Linux stores an extended POSIX ACL in these attributes; a plain mode has neither.
ACL_ATTRIBUTES = frozenset({"system.posix_acl_access", "system.posix_acl_default"})


def _acl_problem(path: Path) -> str | None:
    """A named ACL entry can grant the Portal read access while the mode bits still look right.

    Only a platform or filesystem without extended attributes counts as "no ACL"; any other failure
    to inspect them is a refusal, never an assumption.
    """
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except AttributeError:  # Not Linux: no POSIX ACL attributes exist.
        return None
    except OSError as error:
        if error.errno in {errno.ENOTSUP, errno.EOPNOTSUPP}:
            return None
        return f"{path}: its ACL cannot be inspected ({errno.errorcode.get(error.errno or 0, 'error')})"
    return f"{path} carries an extended ACL" if ACL_ATTRIBUTES & set(names) else None


def _parent_problems(key: Path, *, owner_uid: int, stop_at: Path) -> list[str]:
    found = []
    for parent in key.parents:
        parent_info = parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode):
            found.append(f"{parent} is not a directory")
        elif parent_info.st_uid != owner_uid:
            found.append(f"{parent} is not owned by root")
        elif parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            found.append(f"{parent} is writable by a group or others")
        if problem := _acl_problem(parent):
            found.append(problem)
        if parent == stop_at:
            break
    return found


def problems(key: Path, group: str, portal_user: str, *, owner_uid: int, stop_at: Path) -> list[str]:
    if not key.is_absolute():
        return ["the key path must be absolute"]
    try:
        gid = grp.getgrnam(group).gr_gid
    except KeyError:
        return [f"the Platform group {group} does not exist"]
    try:
        info = key.lstat()
    except FileNotFoundError:
        return [f"{key} is missing"]
    found = []
    if not stat.S_ISREG(info.st_mode):
        found.append(f"{key} is not a regular file")
    elif info.st_uid != owner_uid or info.st_gid != gid or stat.S_IMODE(info.st_mode) != KEY_MODE:
        found.append(f"{key} must be owned by root, group {group}, mode 0640")
    if problem := _acl_problem(key):
        found.append(problem)
    found += _parent_problems(key, owner_uid=owner_uid, stop_at=stop_at)
    try:
        portal = pwd.getpwnam(portal_user)
    except KeyError:
        portal = None  # A split Platform host has no Portal user.
    if portal is not None and gid in os.getgrouplist(portal_user, portal.pw_gid):
        found.append(f"the Portal user {portal_user} is in group {group} and could read the key")
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key", type=Path)
    parser.add_argument("group")
    parser.add_argument("portal_user")
    # Test seams only: production checks root ownership up to /.
    parser.add_argument("--owner-uid", type=int, default=0)
    parser.add_argument("--stop-at", type=Path, default=Path("/"))
    arguments = parser.parse_args()
    found = problems(
        arguments.key, arguments.group, arguments.portal_user, owner_uid=arguments.owner_uid, stop_at=arguments.stop_at
    )
    for problem in found:
        print(f"CrowdSec gateway key refused: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
