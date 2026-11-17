import json
import unittest

from scanners.adapters.semgrep.parser import ParseError, parse


def report(results=None, errors=None, scanned=None):
    return json.dumps(
        {
            "version": "1.99.0",
            "engine_requested": "OSS",
            "results": results or [],
            "errors": errors or [],
            "paths": {"scanned": ["demo.py"] if scanned is None else scanned},
        }
    ).encode()


def result(path="demo.py"):
    return {
        "check_id": "appsec.python.eval",
        "path": path,
        "start": {"line": 1},
        "end": {"line": 1},
        "extra": {"severity": "ERROR", "engine_kind": "OSS", "lines": "untrusted report snippet"},
    }


class ParserTests(unittest.TestCase):
    def test_snapshot_evidence(self):
        observations, coverage = parse(report([result()]), {"demo.py": b"eval(value)"}, "1.99.0")
        self.assertEqual(coverage, "complete")
        self.assertEqual(observations[0]["snippet"], "eval(value)")
        self.assertEqual(observations[0]["severity"], "high")

    def test_clean_partial_unsupported(self):
        for data, sources, expected in [
            (report(), {"demo.py": b"print(1)"}, "complete"),
            (report(errors=[{"message": "error"}]), {"demo.py": b"x"}, "partial"),
            (report(scanned=[]), {"demo.py": b"x"}, "partial"),
            (report(scanned=[]), {}, "unsupported"),
        ]:
            self.assertEqual(parse(data, sources, "1.99.0")[1], expected)

    def test_javascript_typescript_and_partial_coverage(self):
        for path in ("app.js", "app.ts", "component.tsx", "lib.mjs"):
            item = result(path)
            item["check_id"] = "appsec.javascript.eval"
            item["extra"]["severity"] = "WARNING"
            parsed, coverage = parse(
                report([item], scanned=[path]), {path: b"eval(input)"}, "1.99.0"
            )
            self.assertEqual(coverage, "complete")
            self.assertEqual(parsed[0]["snippet"], "eval(input)")
        self.assertEqual(parse(report(scanned=[]), {"app.ts": b"let x=1"}, "1.99.0")[1], "partial")

    def test_host_paths(self):
        for path in ("/etc/passwd", "../demo.py", "a/../../demo.py", "C:/demo.py"):
            with self.subTest(path=path), self.assertRaises(ParseError):
                parse(report([result(path)]), {"demo.py": b"x"}, "1.99.0")

    def test_bad_report(self):
        for data in (
            b"",
            b"{}",
            b"[]",
            report().replace(b"1.99.0", b"0.1.0"),
            b"x" * (20 * 1024 * 1024 + 1),
        ):
            with self.assertRaises(ParseError):
                parse(data, {"demo.py": b"x"}, "1.99.0")

    def test_bad_coordinates_and_rule(self):
        for field, value in (
            ("start", {"line": 0}),
            ("end", {"line": 99}),
            ("check_id", "unknown"),
        ):
            item = result()
            item[field] = value
            with self.assertRaises(ParseError):
                parse(report([item]), {"demo.py": b"x"}, "1.99.0")
