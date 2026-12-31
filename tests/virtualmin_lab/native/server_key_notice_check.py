#!/usr/bin/env python3
"""After a committed move onto a v4 node, one server key everywhere (#787, ADR-0073 section 9, Acceptance 5).

Run against the native canary Platform after the commercial acceptance's migration step, for the moved account:

  check --manifest <native VM manifest> --domain <the moved account's domain>

It passes only when all four are the same SHA256 fingerprint:
- what the File access section shows (`file_access_details`, which must say the account's access is available);
- the move's server-key notice, which must name that server and be queued or sent on the SFTP branch;
- the body of the notice's email, as stored (decrypted);
- the key the section's host presents on port 2222, scanned from this controller. The listener answers only allowed
  sources, so first allow this controller's address in the account's File access section (COMMERCIAL_ACCEPTANCE.md).

A target without customer SFTP is refused, never passed. It reads only: no push, no email, no node change, and it
refuses to start Django unless the run's native crypto binding already exists for this database.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PORT = 2222
KEY_TYPE = "ssh-ed25519"
NOTICE_STATES = frozenset({"queued", "sent"})


def fingerprint(blob_base64: str) -> str:
    """OpenSSH's SHA256 fingerprint of a base64 public key blob."""
    blob = base64.b64decode(blob_base64, validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def keyscan_fingerprint(output: str) -> str:
    """The one ed25519 key in ssh-keyscan's output, as a fingerprint; "" for none, and an error for two."""
    found = []
    for line in output.splitlines():
        fields = line.split()
        if line.startswith("#") or len(fields) < 3 or fields[1] != KEY_TYPE:
            continue
        found.append(fingerprint(fields[2]))
    if len(set(found)) > 1:
        raise ValueError("The listener presented more than one ed25519 key")
    return found[0] if found else ""


def judge(*, file_access: str, notice: str, email_body: str, listener: str) -> list[str]:
    """What disagrees; empty when the section, the notice, its email and the listener show one key."""
    problems = []
    if not file_access:
        problems.append("the File access section shows no fingerprint (no enrolled ed25519 key)")
    if not listener:
        problems.append(f"the listener presented no ed25519 key on {PORT}")
    if notice != file_access:
        problems.append(f"the notice names {notice or 'no key'}, the section {file_access or 'none'}")
    if listener and listener != file_access:
        problems.append(f"the listener presents {listener}, the section {file_access or 'none'}")
    if file_access and file_access not in email_body:
        problems.append("the notice's email does not carry the fingerprint")
    return problems


def scan(host: str) -> str:
    completed = subprocess.run(  # noqa: S603 -- fixed argv; the host comes from Platform's own record
        ["ssh-keyscan", "-T", "10", "-t", "ed25519", "-p", str(PORT), host],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return keyscan_fingerprint(completed.stdout)


def require_existing_binding(manifest: Path, run: str, database: str) -> None:
    """Django's native settings write the crypto binding when it is missing: a read-only check must never be first."""
    marker = manifest.parent / f"{run}.native-crypto.json"
    if marker.is_symlink() or not marker.is_file():
        raise ValueError("The native crypto binding does not exist yet: run the native setup first")
    try:
        bound = json.loads(marker.read_text(encoding="utf-8")).get("database")
    except (OSError, ValueError) as error:
        raise ValueError("The native crypto binding is unreadable") from error
    if bound != database:
        raise ValueError(f"The native crypto binding is for {bound!r}, not DB_NAME {database!r}")


def evidence(domain: str) -> dict[str, object]:
    """Read the moved account's facts from the canary Platform (after django.setup)."""
    from apps.provisioning import sftp_customer  # noqa: PLC0415 -- after setup
    from apps.provisioning.models import ServerKeyNotice  # noqa: PLC0415
    from apps.provisioning.sftp_push import node_takes_sftp  # noqa: PLC0415
    from apps.provisioning.virtualmin_models import VirtualminAccount  # noqa: PLC0415

    account = VirtualminAccount.objects.select_related("server").filter(domain=domain).first()
    if account is None:
        raise ValueError(f"No hosting account for {domain}")
    if not node_takes_sftp(account.server):
        raise ValueError(f"{account.server.hostname} has no customer SFTP: run this check on a v4 target only")
    notice = ServerKeyNotice.objects.filter(account=account).order_by("-created_at").first()
    if notice is None:
        raise ValueError(f"No server-key notice was recorded for {domain}: was the move committed?")
    if notice.to_server_id != account.server_id or notice.branch != "sftp" or notice.status not in NOTICE_STATES:
        raise ValueError(
            f"The latest notice for {domain} is {notice.status}/{notice.branch} for server {notice.to_server_id}, "
            f"not a queued or sent SFTP notice for the account's server {account.server_id}"
        )
    details = sftp_customer.file_access_details(account)  # exactly what the section is given
    if details.get("access") != "available":
        raise ValueError(f"File access for {domain} is {details.get('access')!r}: the section shows no key")
    host = str(details.get("host") or "")
    file_access = str(details.get("fingerprint") or "")
    listener = scan(host)
    log = notice.email_log
    if log is not None and log.status == "failed":
        raise ValueError(f"The notice's email {log.pk} failed: a failed email is no evidence of what the customer got")
    # Stored sealed; read as the email worker does. A body that can't be read fails the check, never matches.
    email_body = log.get_decrypted_body_text() if log is not None else ""
    return {
        "domain": domain,
        "host": host,
        "server": account.server.hostname,
        "notice": str(notice.pk),
        "notice_status": notice.status,
        "email": str(log.pk) if log is not None else None,
        "email_status": log.status if log is not None else None,
        "applied": (details.get("apply") or {}).get("state"),
        "file_access": file_access,
        "notice_fingerprint": notice.fingerprint,
        "listener": listener,
        "problems": judge(file_access=file_access, notice=notice.fingerprint, email_body=email_body, listener=listener),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check",))
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--domain", required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT / "services/platform"))
    sys.path.insert(0, str(HERE))
    try:
        from apps.infrastructure.native_lab import native_authority, native_run_lock  # noqa: PLC0415

        authority = native_authority(args.manifest.absolute())
        if os.environ.get("NATIVE_VM_MANIFEST", str(authority.path)) != str(authority.path):
            raise ValueError("The check must use this exact native VM authority")
        binding = (authority.path, authority.manifest["run"], os.environ.get("DB_NAME", ""))
        require_existing_binding(*binding)  # before the lock, which creates its file
        with native_run_lock(authority):
            require_existing_binding(*binding)
            os.environ["NATIVE_VM_MANIFEST"] = str(authority.path)
            os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings.native"
            import django  # noqa: PLC0415 -- after the authority and settings are pinned
            from django.core.exceptions import ImproperlyConfigured  # noqa: PLC0415

            try:
                django.setup()
            except ImproperlyConfigured as error:
                raise ValueError(f"The native canary Platform did not start: {error}") from error
            import overage_logic  # noqa: PLC0415 -- the shared canary binding
            from django.conf import settings  # noqa: PLC0415
            from django.db import connection  # noqa: PLC0415

            overage_logic.require_native_canary(
                settings_module=settings.SETTINGS_MODULE,
                vendor=connection.vendor,
                database=str(connection.settings_dict["NAME"]),
                configured_manifest=getattr(settings, "NATIVE_VM_MANIFEST", None),
                manifest=authority.path,
            )
            result = evidence(args.domain)
    except (OSError, ValueError, TypeError, AssertionError) as error:
        parser.exit(1, "Server-key check refused: " + str(error) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    sys.exit(1 if result["problems"] else 0)


if __name__ == "__main__":
    main()
