#!/usr/bin/python3 -I
"""Root key records for the SFTP allowlist helper's pinned key (#787, ADR-0073).

Run by virtualmin_customer_sftp.yml as root, never by Platform at run time.

  inspect FINGERPRINT EXPECTED_LINE FILE...       one JSON line describing the helper's records
  remove-stale FINGERPRINT EXPECTED_LINE FILE...  drop every helper record that is not EXPECTED_LINE

The records that matter are every record of FINGERPRINT and every record of any key that runs the
helper. Afterwards exactly one may remain, EXPECTED_LINE itself. An earlier helper record (another
egress, or the key before a rotation) is stale and removed. A record of FINGERPRINT with any other
options, the controller's own key reused, say, is a conflict the playbook refuses before writing anything.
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
HELPER_OPTION = "command=/usr/local/sbin/praho-sftp-allow"  # as the record's options read once unquoted


def parse(line: str) -> tuple[str, list[str]] | None:
    """(SHA256 fingerprint, options) of one authorized_keys record; None for a blank or comment line,
    ("unparsable", []) for anything else that is not a key record."""
    if not line.strip() or line.lstrip().startswith("#"):
        return None
    try:
        lexer = shlex.shlex(line, posix=True)
        lexer.whitespace_split, lexer.commenters = True, ""
        tokens = list(lexer)
    except ValueError:
        return "unparsable", []
    for index, token in enumerate(tokens[:-1]):
        if token in ALGORITHMS:
            try:
                blob = base64.b64decode(tokens[index + 1], validate=True)
            except (binascii.Error, ValueError):
                return "unparsable", []
            options = ",".join(tokens[:index]).split(",") if index else []
            return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="), options
    return "unparsable", []


def fingerprint_of(line: str) -> str | None:
    parsed = parse(line)
    return parsed[0] if parsed else None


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


def kind(line: str, fingerprint: str, expected: str) -> str | None:
    """exact: the pinned record; stale: any other record that runs the helper (another egress, or a rotated
    key); conflict: the helper key used for anything else; None: a record that is not the helper's business."""
    parsed = parse(line)
    if parsed is None or parsed[0] == "unparsable":
        return None
    if line.strip() == expected:
        return "exact"
    if HELPER_OPTION in parsed[1]:
        return "stale"
    return "conflict" if parsed[0] == fingerprint else None


def inspect(fingerprint: str, expected: str, files: list[str]) -> dict[str, object]:
    found = records(files)
    occurrences = [
        {"file": name, "kind": found_kind}
        for name, line in found
        if (found_kind := kind(line, fingerprint, expected)) is not None
    ]
    return {
        "occurrences": occurrences,
        **{name: sum(1 for item in occurrences if item["kind"] == name) for name in ("exact", "stale", "conflict")},
        "unparsable": sum(1 for _, line in found if fingerprint_of(line) == "unparsable"),
    }


def remove_stale(fingerprint: str, expected: str, files: list[str]) -> bool:
    """Drop every stale helper record; the exact one, conflicts and every other record stay byte for byte."""
    changed = False
    for name in files:
        path = Path(name)
        if path.is_symlink() or not path.exists():
            continue
        lines = path.read_text().splitlines(keepends=True)
        kept = [line for line in lines if kind(line, fingerprint, expected) != "stale"]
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
