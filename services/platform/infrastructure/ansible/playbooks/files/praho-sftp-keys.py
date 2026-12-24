#!/usr/bin/python3 -I
"""Root key records for the SFTP allowlist helper's pinned key (#787, ADR-0073).

Run by virtualmin_customer_sftp.yml as root, never by Platform at run time.

  inspect FINGERPRINT EXPECTED_LINE FILE...       one JSON line describing every record of FINGERPRINT
  remove-stale FINGERPRINT EXPECTED_LINE FILE...  drop every record of FINGERPRINT that is not EXPECTED_LINE

Options attach to each key record, so uniqueness is judged by the key's fingerprint, never by
counting command= lines: the helper key must appear exactly once across root's effective key files,
with exactly the reviewed options. A record of the same key with any other options (the controller's
own key reused, say) is a conflict the playbook refuses before writing anything.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import shlex
import sys
import tempfile
from pathlib import Path

ALGORITHMS = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)
LIMIT = 1024 * 1024
HELPER_OPTION = 'command="/usr/local/sbin/praho-sftp-allow"'


def fingerprint_of(line: str) -> str | None:
    """The SHA256 fingerprint of one authorized_keys record, or None for a blank, comment or unparsable line."""
    if not line.strip() or line.lstrip().startswith("#"):
        return None
    try:
        lexer = shlex.shlex(line, posix=True)
        lexer.whitespace_split, lexer.commenters = True, ""
        tokens = list(lexer)
    except ValueError:
        return "unparsable"
    for index, token in enumerate(tokens[:-1]):
        if token in ALGORITHMS:
            try:
                blob = base64.b64decode(tokens[index + 1], validate=True)
            except (binascii.Error, ValueError):
                return "unparsable"
            return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return "unparsable"


def records(files: list[str]) -> list[tuple[str, str]]:
    found = []
    for name in files:
        path = Path(name)
        if path.is_symlink():
            raise ValueError(f"symlinked key file {name}")
        if not path.exists():
            continue
        content = path.read_bytes()
        if len(content) > LIMIT:
            raise ValueError(f"oversized key file {name}")
        found += [(name, line) for line in content.decode().splitlines()]
    return found


def kind(line: str, expected: str) -> str:
    """exact: the pinned record; stale: an earlier pinned record (other egress); conflict: the key used for anything else."""
    if line.strip() == expected:
        return "exact"
    options = line.strip().split(" ", 1)[0]
    return "stale" if HELPER_OPTION in options.split(",") and options.startswith("restrict,") else "conflict"


def inspect(fingerprint: str, expected: str, files: list[str]) -> dict[str, object]:
    found = records(files)
    occurrences = [
        {"file": name, "kind": kind(line, expected)} for name, line in found if fingerprint_of(line) == fingerprint
    ]
    return {
        "occurrences": occurrences,
        **{name: sum(1 for item in occurrences if item["kind"] == name) for name in ("exact", "stale", "conflict")},
        "unparsable": sum(1 for _, line in found if fingerprint_of(line) == "unparsable"),
    }


def remove_stale(fingerprint: str, expected: str, files: list[str]) -> bool:
    """Drop earlier pinned records of the helper key; the exact one, conflicts and other keys stay byte for byte."""
    changed = False
    for name in files:
        path = Path(name)
        if path.is_symlink() or not path.exists():
            continue
        lines = path.read_text().splitlines(keepends=True)
        kept = [line for line in lines if fingerprint_of(line) != fingerprint or kind(line, expected) != "stale"]
        if kept == lines:
            continue
        status = path.stat()
        descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        with os.fdopen(descriptor, "w") as handle:
            handle.writelines(kept)
            handle.flush()
            os.fsync(handle.fileno())
        os.chown(temporary, status.st_uid, status.st_gid)
        os.chmod(temporary, status.st_mode & 0o7777)
        os.replace(temporary, path)
        changed = True
    return changed


def main(argv: list[str]) -> int:
    if len(argv) < 5 or argv[1] not in {"inspect", "remove-stale"} or not argv[2].startswith("SHA256:"):  # noqa: PLR2004 -- mode, fingerprint, line, one file at least
        print("usage: praho-sftp-keys inspect|remove-stale FINGERPRINT EXPECTED_LINE FILE...", file=sys.stderr)
        return 64
    mode, fingerprint, expected, files = argv[1], argv[2], argv[3].strip(), argv[4:]
    if fingerprint_of(expected) != fingerprint:
        print("praho-sftp-keys: the expected line is not a record of that key", file=sys.stderr)
        return 65
    if mode == "inspect":
        print(json.dumps(inspect(fingerprint, expected, files), sort_keys=True))
        return 0
    print(json.dumps({"changed": remove_stale(fingerprint, expected, files)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
