"""Creator-side checks, excluded from the skill ZIP."""
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("package", Path(__file__).resolve().parents[1] / "package.py")
package = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(package)


class Archive(unittest.TestCase):
    def test_manifest_and_license(self):
        files = package.load_files()
        package.validate(files)
        files["NOTICE.md"] = b"missing"
        with self.assertRaisesRegex(SystemExit, "notice missing"):
            package.validate(files)

    def test_stale_release_fields(self):
        for name in ("scripts/audit.py", "SKILL.md", "examples/sample-report.json","LICENSE"):
            with self.subTest(name=name):
                files = package.load_files()
                files[name] = files[name].replace(package.VERSION.encode(), b"0.0.0")
                with self.assertRaises(SystemExit):
                    package.validate(files)

    def test_relative_dependency_rejected(self):
        files = package.load_files()
        files["scripts/simulate.py"] += b"\nfrom .json import loads\n"
        with self.assertRaisesRegex(SystemExit, "import"):
            package.validate(files)

    def test_synthetic_credential_in_docs(self):
        files = package.load_files()
        files["SECURITY.md"] += b"\nAPI_KEY=" + b"SyntheticFixtureOnly"
        with self.assertRaisesRegex(SystemExit, "credential"):
            package.validate(files)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "candidate.zip"

    def test_wrong_size_never_opened(self):
        self.path.write_bytes(b"x"*4096)
        with patch.object(Path,"open") as opened, self.assertRaises(SystemExit):
            package.check_existing(self.path,b"ok")
        opened.assert_not_called()

    def test_existing_contents_preserved(self):
        self.path.write_bytes(b"one")
        with self.assertRaises(SystemExit):
            package.check_existing(self.path,b"two")
        self.assertEqual(self.path.read_bytes(), b"one")

    def test_hard_link_never_opened(self):
        self.path.write_bytes(b"one")
        os.link(self.path,self.path.with_suffix(".other"))
        with patch.object(Path,"open") as opened, self.assertRaises(SystemExit):
            package.check_existing(self.path,b"one")
        opened.assert_not_called()

    def test_only_approved_names(self):
        files = package.load_files()
        files["../private.md"] = b"synthetic"
        with self.assertRaises(SystemExit):
            package.validate(files)

    def test_existing_match(self):
        files = package.load_files()
        blob = package.render(files)
        self.path.write_bytes(blob)
        package.check_existing(self.path, package.render(files))
