import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from apps.api.core.archive import InvalidArchive, Limits, inspect_zip


class ArchiveTests(unittest.TestCase):
    def archive(self, entries, limits=Limits()):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, content in entries:
                    archive.writestr(name, content)
            return inspect_zip(path, limits)

    def test_safe_and_nested_archive_is_not_extracted(self):
        result = self.archive([("src/demo.py", "print(1)"), ("nested.zip", b"not unpacked")])
        self.assertEqual([item["path"] for item in result], ["src/demo.py", "nested.zip"])
        self.assertEqual(result[0]["bytes"], 8)

    def test_host_paths(self):
        for name in ("../escape", "/etc/passwd", "a/../../b", "C:/file", "a\\b", "a/./b", "a//b"):
            with self.subTest(name=name), self.assertRaises(InvalidArchive):
                self.archive([(name, "x")])

    def test_unicode_collision(self):
        with self.assertRaises(InvalidArchive):
            self.archive([("é.py", "x"), ("e\u0301.py", "y")])

    def test_file_directory_collision(self):
        with self.assertRaises(InvalidArchive):
            self.archive([("a/b", "x"), ("a", "y")])

    def test_symlink(self):
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaises(InvalidArchive):
            self.archive([(info, "../host")])

    def test_limits(self):
        for entries, limits in [
            ([("a", "x"), ("b", "x")], Limits(files=1)),
            ([("a/b", "x")], Limits(depth=1)),
            ([("a", "xxxx")], Limits(unpacked=3)),
            ([("a", "x" * 10000)], Limits(ratio=2)),
            ([("a", "x")], Limits(compressed=1)),
        ]:
            with self.subTest(limits=limits), self.assertRaises(InvalidArchive):
                self.archive(entries, limits)

    def test_expansion_diagnostics_distinguish_total_and_file_ratio(self):
        cases = [
            ([("src/data.txt", "abcd")], Limits(unpacked=3), "archive_unpacked_limit", "3"),
            ([("test/large.pdf", "x" * 10000)], Limits(ratio=2), "archive_ratio_limit", "2"),
        ]
        for entries, limits, code, limit in cases:
            with self.subTest(code=code):
                with self.assertRaises(InvalidArchive) as raised:
                    self.archive(entries, limits)
                details = raised.exception.details
                self.assertEqual(details["code"], code)
                self.assertEqual(details["path"], entries[0][0])
                self.assertEqual(details["limit"], limit)
                self.assertGreater(float(details["observed"]), float(limit))
                self.assertIn(entries[0][0], details["detail"])

    def test_malformed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.zip"
            path.write_bytes(b"not a zip")
            with self.assertRaises(InvalidArchive):
                inspect_zip(path)

    def test_empty(self):
        with self.assertRaises(InvalidArchive):
            self.archive([])


if __name__ == "__main__":
    unittest.main()
