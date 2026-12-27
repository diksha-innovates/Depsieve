"""Manifest parsers. Each returns a list of Dependency records."""

import json
import re
from dataclasses import dataclass
from typing import Optional

PYPI = "PyPI"
VCPKG = "vcpkg"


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


def parse_file(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    lower = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if lower.endswith(".json"):
        return parse_vcpkg(text, path)
    if lower.endswith(".txt") or lower.endswith(".in"):
        return parse_requirements(text, path)
    raise ValueError("unsupported manifest: %s" % path)
