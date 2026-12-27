import contextlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from depsieve.__main__ import main
from depsieve.advisories import match, parse_advisories
from depsieve.parsers import parse_cmake, parse_requirements, parse_vcpkg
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


CMAKE_TEXT = """
include(FetchContent)
FetchContent_Declare(fmt
  GIT_REPOSITORY https://github.com/fmtlib/fmt.git
  GIT_TAG        10.1.1)  # trailing comment )
fetchcontent_declare(
  json   # name on its own line
  URL "https://example.invalid/download/v3.11.2/json.tar.xz"
)
FetchContent_Declare(gtest GIT_TAG "release-1.12.1")
FetchContent_Declare(abc GIT_TAG 0123abcd9876 GIT_SHALLOW TRUE)
FetchContent_Declare(cur GIT_TAG v2.4.0)
FetchContent_Declare(head GIT_TAG main)
FetchContent_Declare(zz URL https://example.invalid/zz-1.3.0.zip)
"""


class CMakeTests(unittest.TestCase):
    def test_parse(self):
        deps = {d.name: d for d in parse_cmake(CMAKE_TEXT)}
        self.assertEqual(deps["fmt"].version, "10.1.1")
        self.assertEqual(deps["fmt"].line, 3)
        self.assertEqual(deps["fmt"].ecosystem, "CMake")
        self.assertEqual(deps["json"].version, "3.11.2")
        self.assertEqual(deps["gtest"].version, "1.12.1")
        self.assertEqual(deps["cur"].version, "2.4.0")
        self.assertEqual(deps["zz"].version, "1.3.0")

    def test_unversioned_refs_are_unchecked(self):
        deps = {d.name: d for d in parse_cmake(CMAKE_TEXT)}
        self.assertIsNone(deps["abc"].version)   # commit hash
        self.assertIsNone(deps["head"].version)  # branch name
        self.assertEqual(deps["head"].constraint, "")

    def test_unterminated(self):
        with self.assertRaises(ValueError):
            parse_cmake("FetchContent_Declare(fmt GIT_TAG 1.0\n")


SEV_ADV = [
    {"id": "L-1", "package": "a", "ecosystem": "PyPI", "severity": "LOW",
     "affected": [{"introduced": "0", "fixed": "2"}]},
    {"id": "H-1", "package": "b", "ecosystem": "PyPI", "severity": "HIGH",
     "affected": [{"introduced": "0", "fixed": "2"}]},
    {"id": "U-1", "package": "c", "ecosystem": "PyPI",
     "affected": [{"introduced": "0", "fixed": "2"}]},
]


class SeverityAndExitTests(unittest.TestCase):
    def run_scan(self, reqs, *flags):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "db.json")
            req = os.path.join(tmp, "requirements.txt")
            with open(db, "w") as fh:
                json.dump(SEV_ADV, fh)
            with open(req, "w") as fh:
                fh.write(reqs)
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", "--db", db, "--json", req] + list(flags))
            return code, json.loads(buf.getvalue())

    def test_min_severity_filters_report(self):
        code, rep = self.run_scan("a==1\nb==1\nc==1\n", "--min-severity", "high")
        self.assertEqual(code, 1)
        # UNKNOWN severity is kept so it is never silently hidden
        self.assertEqual(sorted(f["id"] for f in rep["findings"]), ["H-1", "U-1"])

    def test_fail_on_threshold(self):
        code, rep = self.run_scan("a==1\n", "--fail-on", "HIGH")
        self.assertEqual(code, 0)
        self.assertEqual(len(rep["findings"]), 1)  # still reported
        code, _ = self.run_scan("a==1\nb==1\n", "--fail-on", "high")
        self.assertEqual(code, 1)

    def test_fail_on_never_and_unchecked(self):
        code, _ = self.run_scan("b==1\n", "--fail-on", "never")
        self.assertEqual(code, 0)
        code, _ = self.run_scan("a>=1\n")
        self.assertEqual(code, 0)
        code, _ = self.run_scan("a>=1\n", "--fail-on-unchecked")
        self.assertEqual(code, 1)

    def test_bad_severity_is_usage_error(self):
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
            with contextlib.redirect_stderr(io.StringIO()):
                main(["scan", "--db", "x", "--min-severity", "urgent", "r.txt"])
        self.assertEqual(cm.exception.code, 2)

    def test_example_cmake(self):
        here = os.path.join(os.path.dirname(__file__), "..", "examples")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", "--db", os.path.join(here, "advisories.json"),
                         os.path.join(here, "CMakeLists.txt")])
        self.assertEqual(code, 1)
        self.assertIn("EXAMPLE-0003", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
