"""Selected native paths exclude mail, escaped links, shared inodes and open writers."""

import importlib.util
import os
import tempfile
import unittest.mock
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

HELPER = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files/praho-component-paths.py"


class ComponentPathScopeTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        spec = importlib.util.spec_from_file_location("component_paths", HELPER)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()
        (self.home / "public_html").mkdir()
        (self.home / "Maildir").mkdir()
        (self.home / "public_html/app.php").write_text("website")
        (self.home / "Maildir/message").write_text("retained private message")

    def test_only_selected_content_is_counted_and_included(self):
        scope = self.module.scan_paths(self.home, ("public_html",))
        self.assertEqual(scope["bytes"], len("website"))
        self.assertEqual(scope["files"], ("public_html/app.php",))
        self.assertEqual(len(scope["tree_digest"]), 64)
        self.assertNotIn("Maildir/message", scope["files"])

    def test_link_into_retained_mail_is_refused(self):
        for hard in (False, True):
            alias = self.home / "public_html/mail-link"
            if hard:
                os.link(self.home / "Maildir/message", alias)
            else:
                alias.symlink_to("../Maildir/message")
            with self.subTest(hard=hard), self.assertRaisesRegex(ValueError, "outside|shared"):
                self.module.scan_paths(self.home, ("public_html",))
            alias.unlink()

    def test_internal_links_and_hardlinks_within_selected_scope_are_preserved(self):
        (self.home / "public_html/current").symlink_to("app.php")
        os.link(self.home / "public_html/app.php", self.home / "public_html/hardlink")
        scope = self.module.scan_paths(self.home, ("public_html",))
        self.assertEqual(scope["bytes"], len("website"))
        self.assertEqual(set(scope["files"]), {"public_html/app.php", "public_html/current", "public_html/hardlink"})

    def test_entire_home_traversal_and_reserved_roots_are_refused(self):
        for selected in (".", "Maildir", "../outside", "public_html/../Maildir", "/etc", ".ssh"):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                self.module.scan_paths(self.home, (selected,))

    def test_scope_detects_preopened_selected_file_even_after_rename(self):
        path = self.home / "public_html/app.php"
        with path.open("ab") as opened:
            info = os.fstat(opened.fileno())
            scope = self.module.scan_paths(self.home, ("public_html",))
            path.rename(self.home / "public_html/renamed.php")
            self.assertIn((info.st_dev, info.st_ino), scope["inodes"])
            self.assertNotIn(
                (self.home / "Maildir/message").stat().st_ino, {inode for _device, inode in scope["inodes"]}
            )

    def test_nested_selected_roots_and_symlinked_ancestors_are_refused(self):
        (self.home / "public_html/uploads").mkdir()
        with self.assertRaises(ValueError):
            self.module.scan_paths(self.home, ("public_html", "public_html/uploads"))
        (self.home / "application").symlink_to("public_html", target_is_directory=True)
        with self.assertRaises(ValueError):
            self.module.scan_paths(self.home, ("application/uploads",))

    def test_a_directory_swapped_for_a_link_after_it_was_seen_never_redirects_the_walk(self):
        (self.home / "public_html/sub").mkdir()
        (self.home / "public_html/sub/inner.php").write_text("inner")
        sub = self.home / "public_html/sub"
        sub_inode = sub.stat().st_ino
        real_scandir = os.scandir
        swapped = []

        def scandir_then_swap(target):
            # The swap lands after the walk has seen sub as a directory and before sub is listed.
            names_sub = isinstance(target, int) and os.fstat(target).st_ino == sub_inode
            if not swapped and (names_sub or str(target) == str(sub)):
                sub.rename(self.home / "public_html/sub.real")
                sub.symlink_to(self.home / "Maildir")
                swapped.append(True)
            return real_scandir(target)

        with unittest.mock.patch.object(self.module.os, "scandir", side_effect=scandir_then_swap):
            try:
                scope = self.module.scan_paths(self.home, ("public_html",))
            except ValueError as error:
                self.assertRegex(str(error), "changed|outside")
            else:
                # Whatever the walk saw, it is the website's own content, never the retained mail behind the link.
                self.assertNotIn("public_html/sub/message", scope["files"])
                self.assertIn("public_html/sub/inner.php", scope["files"])
        self.assertEqual(swapped, [True])

    def test_nesting_beyond_the_bound_is_refused_before_it_is_walked(self):
        deep = self.home / "public_html"
        for _ in range(self.module.MAX_DEPTH):
            deep = deep / "d"
        deep.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "nested beyond"):
            self.module.scan_paths(self.home, ("public_html",))

    def test_each_entry_counts_once_against_the_limit(self):
        for name in ("a", "b"):
            (self.home / "public_html" / name).mkdir()
        (self.home / "public_html/a/f").write_text("x")
        # root, app.php, a, b, a/f: exactly five entries.
        with unittest.mock.patch.object(self.module, "MAX_ENTRIES", 5):
            self.assertEqual(len(self.module.scan_paths(self.home, ("public_html",))["entries"]), 5)
        with (
            unittest.mock.patch.object(self.module, "MAX_ENTRIES", 4),
            self.assertRaisesRegex(ValueError, "qualification limit"),
        ):
            self.module.scan_paths(self.home, ("public_html",))

    def test_root_sizes_and_identities_come_from_the_walk(self):
        (self.home / "uploads").mkdir()
        os.link(self.home / "public_html/app.php", self.home / "uploads/same.php")
        (self.home / "uploads/own.bin").write_bytes(b"12345")
        scope = self.module.scan_paths(self.home, ("public_html", "uploads"))
        root = (self.home / "uploads").stat()
        self.assertEqual(scope["roots"]["uploads"], {"device": root.st_dev, "inode": root.st_ino, "bytes": 5})
        # The hardlinked file counts once, under the first root in path order.
        self.assertEqual(scope["roots"]["public_html"]["bytes"], len("website"))
