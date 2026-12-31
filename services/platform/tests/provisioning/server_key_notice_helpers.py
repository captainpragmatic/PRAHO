"""Shared checks for the move notice written at each real move call site (#787, commit 6b)."""

from __future__ import annotations

from typing import Any

from apps.provisioning.server_key_notice_models import ServerKeyNotice
from apps.provisioning.sftp_keys import fingerprint
from apps.provisioning.virtualmin_models import VirtualminServer

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


def give_customer_sftp(server: VirtualminServer) -> None:
    """The move's target takes customer SFTP and has its listener's key enrolled (on its deployment, if managed)."""
    from apps.infrastructure.models import NodeDeployment  # noqa: PLC0415

    VirtualminServer.objects.filter(pk=server.pk).update(
        security_policy_version="virtualmin-web-only-v4", imported_ssh_host_keys=KEY
    )
    NodeDeployment.objects.filter(virtualmin_server_id=server.pk).update(ssh_host_keys=KEY)


def assert_one_move_notice(test: Any, account: Any, migration: Any, *, key: str | None = KEY) -> None:
    """Exactly one notice, keyed by this move, naming the target and the key its listener serves (none: no SFTP)."""
    (notice,) = ServerKeyNotice.objects.filter(account_id=account.pk)
    test.assertEqual(
        (notice.cause_id, notice.from_server_id, notice.to_server_id, notice.fingerprint),
        (
            str(migration.pk),
            migration.source_server_id,
            migration.target_server_id,
            fingerprint(key) if key else "",
        ),
    )
