import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from docset_integrity import (IntegrityError, create_manifest, verify_manifest, read_manifest, main)


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "docs"
        self.root.mkdir()
        (self.root / "a.txt").write_bytes(b"alpha")
        (self.root / "b.txt").write_bytes(b"beta")
        self.manifest = self.base / "manifest.json"

    def snapshot(self):
        return create_manifest(self.root, self.manifest)

    def test_roundtrip(self):
        self.snapshot()
        self.assertEqual(verify_manifest(self.root, self.manifest)["status"], "clean")

    def test_changed_same_size(self):
        self.snapshot()
        (self.root / "a.txt").write_bytes(b"omega")
        result = verify_manifest(self.root, self.manifest)
        self.assertEqual(result["status"], "different")
        self.assertEqual([x["path"] for x in result["changed"]], ["a.txt"])

    def test_missing_and_unexpected(self):
        self.snapshot()
        (self.root / "a.txt").unlink()
        (self.root / "c.txt").write_bytes(b"other")
        result = verify_manifest(self.root, self.manifest)
        self.assertEqual(result["missing"], ["a.txt"])
        self.assertEqual(result["unexpected"], ["c.txt"])

    def test_duplicate_contents(self):
        (self.root / "copy.txt").write_bytes(b"alpha")
        self.assertEqual(self.snapshot()["duplicates"], [["a.txt", "copy.txt"]])

    def test_unicode_and_nested_files(self):
        folder = self.root / "архив"
        folder.mkdir()
        (folder / "文書.txt").write_bytes(b"data")
        self.snapshot()
        self.assertIn("архив/文書.txt", read_manifest(self.manifest))

    def test_manifest_outside_root(self):
        with self.assertRaises(IntegrityError):
            create_manifest(self.root, self.root / "inside.json")

    def test_no_overwrite(self):
        self.snapshot()
        original = self.manifest.read_bytes()
        (self.root / "c.txt").write_bytes(b"other")
        with self.assertRaises(FileExistsError):
            self.snapshot()
        self.assertEqual(self.manifest.read_bytes(), original)

    def test_manifest_rejects_traversal(self):
        self.snapshot()
        data = json.loads(self.manifest.read_text())
        data["files"]["../other"] = data["files"]["a.txt"]
        self.manifest.write_text(json.dumps(data))
        with self.assertRaises(IntegrityError):
            verify_manifest(self.root, self.manifest)

    def test_duplicate_json_keys(self):
        self.manifest.write_text('{"version":1,"version":1,"algorithm":"sha256","files":{}}')
        with self.assertRaises(IntegrityError):
            read_manifest(self.manifest)

    def test_invalid_digest(self):
        self.snapshot()
        data = json.loads(self.manifest.read_text())
        data["files"]["a.txt"]["sha256"] = "bad"
        self.manifest.write_text(json.dumps(data))
        with self.assertRaises(IntegrityError):
            read_manifest(self.manifest)

    def test_symlink_not_silently_ignored(self):
        try:
            (self.root / "link").symlink_to(self.root / "a.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unsupported")
        with self.assertRaises(IntegrityError):
            self.snapshot()

    def test_cli_exit_codes(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["snapshot", str(self.root), str(self.manifest)]), 0)
            self.assertEqual(main(["verify", str(self.root), str(self.manifest)]), 0)
            (self.root / "a.txt").unlink()
            self.assertEqual(main(["verify", str(self.root), str(self.manifest)]), 1)
            self.assertEqual(main(["verify", str(self.root), str(self.base / "missing")]), 2)

    def test_source_bytes_unchanged(self):
        original = {p.name: p.read_bytes() for p in self.root.iterdir()}
        self.snapshot()
        verify_manifest(self.root, self.manifest)
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, original)


if __name__ == "__main__":
    unittest.main()
