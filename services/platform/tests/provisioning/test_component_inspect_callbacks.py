"""The node accepts only reviewed Webmin versions running the exact hashed Virtualmin callbacks."""

import hashlib
import importlib.util
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.test import SimpleTestCase


class NativeCallbackQualificationTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        path = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files/praho-component-inspect.py"
        spec = importlib.util.spec_from_file_location("component_source_callbacks", path)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def preparation(self, webmin, virtualmin="8.3.0", callback="reviewed callback"):
        reviewed = {name: hashlib.sha256(b"reviewed callback").hexdigest() for name in self.module.QUALIFIED_CALLBACKS}

        def read(path, _limit=None):
            return webmin + "\n" if path.name == "version" else callback

        with (
            patch.object(self.module, "QUALIFIED_CALLBACKS", reviewed),
            patch.object(self.module, "_read", side_effect=read),
            patch.object(self.module, "_fields", return_value={"version": virtualmin}),
        ):
            return self.module._callbacks()[1]

    def test_current_and_previously_reviewed_webmin_run_the_hashed_callbacks(self):
        for webmin in ("2.691", "2.690", "2.680", "2.670"):
            with self.subTest(webmin=webmin):
                self.assertEqual(self.preparation(webmin), [])

    def test_unreviewed_versions_or_changed_callbacks_need_qualification(self):
        for webmin, virtualmin, callback in (
            ("2.700", "8.3.0", "reviewed callback"),
            ("2.692", "8.3.0", "reviewed callback"),
            ("2.660", "8.3.0", "reviewed callback"),
            ("2.691", "8.4.0", "reviewed callback"),
            ("2.691", "8.3.0", "changed callback"),
        ):
            with self.subTest(webmin=webmin, virtualmin=virtualmin, callback=callback):
                self.assertNotEqual(self.preparation(webmin, virtualmin, callback), [])


class PathFactsTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        path = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files/praho-component-inspect.py"
        spec = importlib.util.spec_from_file_location("component_source_path_facts", path)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_root_facts_come_from_the_qualified_walk_without_reopening_names(self):
        scope = {
            "files": ("public_html/app.php",),
            "tree_digest": "d" * 64,
            "roots": {"public_html": {"device": 7, "inode": 11, "bytes": 42}},
        }
        home = Path("/nonexistent-home")
        with (
            patch.object(self.module.paths, "scan_paths", return_value=scope),
            patch.object(Path, "lstat", side_effect=AssertionError("a name was reopened after qualification")),
        ):
            facts, _scope = self.module._path_facts(home, [{"relative": "public_html", "kind": "web"}])
        self.assertEqual(
            facts,
            [{"relative": "public_html", "kind": "web", "device": 7, "inode": 11, "bytes": 42, "tree_digest": "d" * 64}],
        )
