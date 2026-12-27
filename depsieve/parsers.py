"""Manifest parsers. Each returns a list of Dependency records."""

import json
import re
from dataclasses import dataclass
from typing import Optional

PYPI = "PyPI"
VCPKG = "vcpkg"
CMAKE = "CMake"


@dataclass
class Dependency:
    name: str
    version: Optional[str]   # None when the file gives no usable version
    ecosystem: str
    source: str
    line: int = 0
    constraint: str = "=="   # "==" exact pin, ">=" minimum, "" unpinned


def normalize_name(name, ecosystem):
    if ecosystem == PYPI:
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


_REQ = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*"
    r"(?P<spec>[^;]*?)\s*(?:;.*)?$")
_PIN = re.compile(r"^===?\s*(?P<ver>[A-Za-z0-9.!+_-]+)$")


def parse_requirements(text, source="requirements.txt"):
    deps = []
    logical, start = "", 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not logical:
            start = lineno
        if line.endswith("\\"):
            logical += line[:-1] + " "
            continue
        logical += line
        entry, logical = logical.strip(), ""
        if not entry or entry.startswith("-") or "://" in entry or entry.startswith("."):
            continue  # options, includes, URLs and local paths are skipped
        m = _REQ.match(entry)
        if not m:
            continue
        spec = m.group("spec").strip()
        pin = _PIN.match(spec)
        if pin and "*" not in spec:
            deps.append(Dependency(m.group("name"), pin.group("ver"), PYPI,
                                   source, start, "=="))
        else:
            deps.append(Dependency(m.group("name"), None, PYPI, source, start, ""))
    return deps


_VCPKG_VERSION_KEYS = ("version", "version-semver", "version-date", "version-string")


def parse_vcpkg(text, source="vcpkg.json"):
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("%s: top level must be an object" % source)
    overrides = {}
    for ov in data.get("overrides", []) or []:
        if isinstance(ov, dict) and "name" in ov:
            for key in _VCPKG_VERSION_KEYS:
                if key in ov:
                    ver = str(ov[key])
                    if ov.get("port-version"):
                        ver += "#%s" % ov["port-version"]
                    overrides[ov["name"]] = ver
                    break
    deps = []
    for item in data.get("dependencies", []) or []:
        if isinstance(item, str):
            name, minimum = item, None
        elif isinstance(item, dict) and "name" in item:
            name, minimum = item["name"], item.get("version>=")
        else:
            continue
        if name in overrides:
            deps.append(Dependency(name, overrides[name], VCPKG, source, 0, "=="))
        elif minimum:
            deps.append(Dependency(name, str(minimum), VCPKG, source, 0, ">="))
        else:
            deps.append(Dependency(name, None, VCPKG, source, 0, ""))
    return deps


_FC_CALL = re.compile(r"\bFetchContent_Declare\s*\(", re.IGNORECASE)
_SHA = re.compile(r"^[0-9a-fA-F]{7,40}$")
_URL_VER = re.compile(r"[-_/]v?(\d+(?:\.\d+)+)(?=[-_/]|\.[A-Za-z]|$)")
_TAG_VER = re.compile(r"^[A-Za-z_-]*?[-_]?v?(\d+(?:[._]\d+)*[A-Za-z0-9.]*)$")


def _cmake_args(text, start):
    """Return (args, end) for the call whose '(' is just before start."""
    depth, i, buf, args, quote = 1, start, "", [], False
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and i + 1 < len(text):
                buf += text[i + 1]
                i += 2
                continue
            if c == '"':
                quote = False
                args.append(buf)
                buf = ""
            else:
                buf += c
        elif c == '"':
            quote = True
        elif c == "#":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif c in "() \t\r\n":
            if buf:
                args.append(buf)
                buf = ""
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return args, i
        else:
            buf += c
        i += 1
    raise ValueError("unterminated FetchContent_Declare")


def _version_from_tag(tag):
    if _SHA.match(tag) and not tag.isdigit():
        return None  # commit hash, not a version
    m = _TAG_VER.match(tag)
    return m.group(1).replace("_", ".") if m else None


def parse_cmake(text, source="CMakeLists.txt"):
    deps = []
    for m in _FC_CALL.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        try:
            args, _ = _cmake_args(text, m.end())
        except ValueError:
            raise ValueError("%s:%d: unterminated FetchContent_Declare" % (source, line))
        if not args:
            continue
        name, version = args[0], None
        opts = {}
        for key, val in zip(args[1:], args[2:]):
            if key.isupper() and key not in opts:
                opts[key] = val
        if "GIT_TAG" in opts:
            version = _version_from_tag(opts["GIT_TAG"])
        elif "URL" in opts:
            found = _URL_VER.findall(opts["URL"].split("://", 1)[-1])
            version = found[-1] if found else None  # last one is usually the file
        deps.append(Dependency(name, version, CMAKE, source, line,
                               "==" if version else ""))
    return deps


def parse_file(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    lower = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if lower == "cmakelists.txt" or lower.endswith(".cmake"):
        return parse_cmake(text, path)
    if lower.endswith(".json"):
        return parse_vcpkg(text, path)
    if lower.endswith(".txt") or lower.endswith(".in"):
        return parse_requirements(text, path)
    raise ValueError("unsupported manifest: %s" % path)
