"""Local advisory database (OSV-like JSON) and matching."""

import json
from dataclasses import dataclass, field
from typing import List

from .parsers import normalize_name
from .version import in_range


@dataclass
class Advisory:
    id: str
    package: str
    ecosystem: str
    severity: str = "UNKNOWN"
    summary: str = ""
    affected: List[dict] = field(default_factory=list)

    def affects(self, version):
        return any(in_range(version, r.get("introduced"), r.get("fixed"),
                            r.get("last_affected")) for r in self.affected)

    def fixed_versions(self):
        return [r["fixed"] for r in self.affected if r.get("fixed")]


@dataclass
class Finding:
    dependency: object
    advisory: Advisory


def load_advisories(path):
    with open(path, encoding="utf-8") as fh:
        return parse_advisories(json.load(fh))


def parse_advisories(data):
    items = data.get("advisories") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("advisory file must be a list or {\"advisories\": [...]}")
    out = []
    for i, item in enumerate(items):
        for key in ("id", "package", "ecosystem", "affected"):
            if key not in item:
                raise ValueError("advisory #%d missing %r" % (i, key))
        out.append(Advisory(item["id"], item["package"], item["ecosystem"],
                            str(item.get("severity", "UNKNOWN")).upper(),
                            item.get("summary", ""), list(item["affected"])))
    return out


def match(dependencies, advisories):
    """Return (findings, unchecked) where unchecked lacks a usable version."""
    index = {}
    for adv in advisories:
        key = (adv.ecosystem.lower(), normalize_name(adv.package, adv.ecosystem))
        index.setdefault(key, []).append(adv)
    findings, unchecked = [], []
    for dep in dependencies:
        if not dep.version:
            unchecked.append(dep)
            continue
        key = (dep.ecosystem.lower(), normalize_name(dep.name, dep.ecosystem))
        for adv in index.get(key, []):
            try:
                hit = adv.affects(dep.version)
            except ValueError:
                unchecked.append(dep)
                break
            if hit:
                findings.append(Finding(dep, adv))
    return findings, unchecked
