"""Runs the staged-archive writer probe (praho-archive-busy.sh) against a fake process table.

The cleanup sweep removes a deferred backup archive only after this probe, run on the node,
proves no backup writer may still hold it (#428). The fake table is a directory standing in for
/proc: one numeric directory per process with its NUL-separated ``cmdline`` and an ``fd``
directory of symlinks. Every case that cannot prove idleness must report busy.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

SCRIPT = Path(settings.BASE_DIR) / "infrastructure" / "ansible" / "playbooks" / "files" / "praho-archive-busy.sh"
ARCHIVE_NAME = "virtualmin_backup_" + "a" * 32 + ".tar.gz"


class ArchiveBusyProbeTests(SimpleTestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.proc = self.root / "proc"
        self.staging = self.root / "staging"
        self.proc.mkdir()
        self.staging.mkdir()
        self.archive = self.staging / ARCHIVE_NAME
        for suffix in ("", ".dom", ".info"):
            Path(f"{self.archive}{suffix}").write_bytes(b"x")
        self.process("1", "/sbin/init")
        self.process("812", "/usr/sbin/sshd", "-D")

    def process(self, pid: str, *argv: str, open_files: tuple[Path, ...] = ()) -> Path:
        directory = self.proc / pid
        (directory / "fd").mkdir(parents=True)
        (directory / "cmdline").write_bytes(b"".join(arg.encode() + b"\0" for arg in argv))
        (directory / "fd" / "0").symlink_to("/dev/null")
        for number, path in enumerate(open_files, start=3):
            (directory / "fd" / str(number)).symlink_to(path)
        return directory

    def probe(self, archive_path: str | None = None) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PRAHO_PROC_ROOT": str(self.proc),
            "PRAHO_ARCHIVE_PATH": archive_path or str(self.archive),
        }
        return subprocess.run(  # noqa: S603  # Fixed repository script, test-controlled environment
            ["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30, check=False
        )

    def assert_busy(self, reason: str, archive_path: str | None = None) -> None:
        run = self.probe(archive_path)
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertEqual(run.stdout.strip().split()[:1], ["PRAHO_ARCHIVE_BUSY"], run.stdout + run.stderr)
        self.assertIn(reason, run.stdout)
        for suffix in ("", ".dom", ".info"):
            self.assertTrue(Path(f"{self.archive}{suffix}").exists(), suffix)

    def test_idle_node_reports_idle(self) -> None:
        run = self.probe()
        self.assertEqual((run.returncode, run.stdout.strip()), (0, "PRAHO_ARCHIVE_IDLE"), run.stderr)

    def test_remote_api_parent_alone_is_busy(self) -> None:
        self.process("900", "/usr/bin/perl", "/usr/share/webmin/virtual-server/remote.cgi")
        self.assert_busy("backup_running")

    def test_backup_program_child_alone_is_busy(self) -> None:
        self.process("901", "/usr/share/webmin/virtual-server/backup-domain.pl")
        self.assert_busy("backup_running")

    def test_an_unrelated_virtualmin_program_is_not_a_writer(self) -> None:
        self.process("902", "/usr/share/webmin/virtual-server/list-domains.pl", "--multiline")
        run = self.probe()
        self.assertEqual(run.stdout.strip(), "PRAHO_ARCHIVE_IDLE", run.stderr)

    def test_an_open_archive_descriptor_is_busy(self) -> None:
        self.process("903", "/usr/bin/gzip", "-c", open_files=(self.archive,))
        self.assert_busy("archive_open")

    def test_an_open_sidecar_descriptor_is_busy(self) -> None:
        self.process("904", "/usr/bin/perl", open_files=(Path(f"{self.archive}.dom"),))
        self.assert_busy("archive_open")

    def test_an_unreadable_descriptor_table_is_busy(self) -> None:
        directory = self.process("905", "/usr/bin/perl")
        (directory / "fd").chmod(0)
        self.addCleanup((directory / "fd").chmod, 0o700)
        self.assert_busy("unreadable")

    def test_an_empty_process_table_is_busy(self) -> None:
        for pid in ("1", "812"):
            for entry in (self.proc / pid / "fd").iterdir():
                entry.unlink()
            (self.proc / pid / "fd").rmdir()
            (self.proc / pid / "cmdline").unlink()
            (self.proc / pid).rmdir()
        self.assert_busy("no_process_table")

    def test_a_malformed_archive_path_is_busy(self) -> None:
        self.assert_busy("invalid_path", archive_path=f"{self.archive} ; rm -rf /")

    def test_a_descriptor_that_cannot_be_read_as_a_link_is_busy(self) -> None:
        """Only a descriptor that closed meanwhile is benign; any other readlink failure fails closed."""
        directory = self.process("906", "/usr/bin/perl")
        (directory / "fd" / "7").write_bytes(b"")  # present, but readlink fails on it
        self.assert_busy("unreadable_descriptor")
