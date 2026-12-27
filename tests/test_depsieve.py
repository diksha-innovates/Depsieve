import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from depsieve.__main__ import main
from depsieve.advisories import match, parse_advisories
from depsieve.parsers import parse_requirements, parse_vcpkg
from depsieve.version import Version, in_range


class VersionTests(unittest.TestCase):
    def test_numeric_ordering(self):
        self.assertLess(Version("1.9"), Version("1.10"))
        self.assertEqual(Version("1.2"), Version("1.2.0"))
        self.assertLess(Version("2.0rc1"), Version("2.0"))
        self.assertLess(Version("2.0a1"), Version("2.0b1"))
        self.assertLess(Version("2.0.dev1"), Version("2.0a1"))
        self.assertGreater(Version("2.0.post1"), Version("2.0"))

    def test_vcpkg_port_suffix_and_dates(self):
        self.assertEqual(Version("1.2.13#2"), Version("1.2.13"))
        self.assertLess(Version("2023-01-05"), Version("2023-11-01"))

    def test_rejects_garbage(self):
        with self.assertRaises(ValueError):
            Version("latest")

    def test_in_range(self):
        self.assertTrue(in_range("2.28.0", "0", "2.31.0"))
        self.assertFalse(in_range("2.31.0", "0", "2.31.0"))
        self.assertTrue(in_range("1.5", "1.0", last_affected="1.5"))
        self.assertFalse(in_range("0.9", "1.0", "2.0"))


class RequirementsTests(unittest.TestCase):
    def test_parse(self):
        text = ("# comment\nRequests[security]==2.28.0 ; python_version>'3'\n"
                "flask>=2.0\n-r other.txt\nnumpy == 1.26.0  # pinned\n"
                "django==\\\n  4.2.1\nfoo==1.*\n")
        deps = {d.name: d for d in parse_requirements(text)}
        self.assertEqual(deps["Requests"].version, "2.28.0")
        self.assertEqual(deps["Requests"].line, 2)
        self.assertIsNone(deps["flask"].version)
        self.assertEqual(deps["numpy"].version, "1.26.0")
        self.assertEqual(deps["django"].version, "4.2.1")
        self.assertIsNone(deps["foo"].version)
        self.assertNotIn("-r", deps)


class VcpkgTests(unittest.TestCase):
    def test_parse(self):
        text = json.dumps({
            "dependencies": ["zlib", {"name": "fmt", "version>=": "10.0.0"}, "curl"],
            "overrides": [{"name": "zlib", "version": "1.2.13", "port-version": 1}],
        })
        deps = {d.name: d for d in parse_vcpkg(text)}
        self.assertEqual(deps["zlib"].version, "1.2.13#1")
        self.assertEqual(deps["fmt"].constraint, ">=")
        self.assertIsNone(deps["curl"].version)


ADV = {"advisories": [
    {"id": "T-1", "package": "Requests", "ecosystem": "PyPI", "severity": "high",
     "affected": [{"introduced": "0", "fixed": "2.31.0"}]},
    {"id": "T-2", "package": "zlib", "ecosystem": "vcpkg",
     "affected": [{"introduced": "1.2.0", "last_affected": "1.2.13"}]},
]}


class MatchTests(unittest.TestCase):
    def test_match_and_normalization(self):
        deps = parse_requirements("requests==2.28.0\nflask\n") + \
            parse_vcpkg('{"dependencies":["zlib"],'
                        '"overrides":[{"name":"zlib","version":"1.3"}]}')
        findings, unchecked = match(deps, parse_advisories(ADV))
        self.assertEqual([f.advisory.id for f in findings], ["T-1"])
        self.assertEqual(findings[0].advisory.severity, "HIGH")
        self.assertEqual([d.name for d in unchecked], ["flask"])

    def test_ecosystem_must_match(self):
        deps = parse_requirements("zlib==1.2.5\n")
        findings, _ = match(deps, parse_advisories(ADV))
        self.assertEqual(findings, [])

    def test_bad_advisory(self):
        with self.assertRaises(ValueError):
            parse_advisories([{"id": "x"}])


class CliTests(unittest.TestCase):
    def test_scan_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "db.json")
            req = os.path.join(tmp, "requirements.txt")
            with open(db, "w") as fh:
                json.dump(ADV, fh)
            with open(req, "w") as fh:
                fh.write("requests==2.30.0\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", "--db", db, "--json", req])
            self.assertEqual(code, 1)
            report = json.loads(buf.getvalue())
            self.assertEqual(report["findings"][0]["id"], "T-1")
            self.assertEqual(report["findings"][0]["fixed"], ["2.31.0"])

    def test_scan_clean_text(self):
        here = os.path.join(os.path.dirname(__file__), "..", "examples")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", "--db", os.path.join(here, "advisories.json"),
                         os.path.join(here, "requirements.txt"),
                         os.path.join(here, "vcpkg.json")])
        self.assertEqual(code, 1)
        self.assertIn("EXAMPLE-0001", buf.getvalue())
        self.assertIn("EXAMPLE-0002", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
