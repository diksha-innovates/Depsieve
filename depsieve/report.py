"""Text and JSON reports."""

import json

_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}
SEVERITIES = ("LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL")


def at_least(findings, minimum):
    """Keep findings with severity >= minimum. UNKNOWN/other values are kept."""
    if not minimum:
        return list(findings)
    limit = _ORDER[minimum.upper()]
    return [f for f in findings if _ORDER.get(f.advisory.severity, -1) <= limit]


def _sorted(findings):
    return sorted(findings, key=lambda f: (_ORDER.get(f.advisory.severity, 9),
                                           f.dependency.name.lower()))


def render_text(findings, unchecked):
    lines = []
    for f in _sorted(findings):
        d, a = f.dependency, f.advisory
        where = "%s:%d" % (d.source, d.line) if d.line else d.source
        fix = ", ".join(a.fixed_versions()) or "none listed"
        note = " (minimum constraint)" if d.constraint == ">=" else ""
        lines.append("%-8s %s %s %s%s  [%s]  fixed: %s  %s" % (
            a.severity, a.id, d.name, d.version, note, where, fix, a.summary))
    for d in unchecked:
        lines.append("SKIP     %s (%s): no exact version to check  [%s]"
                     % (d.name, d.ecosystem, d.source))
    lines.append("%d finding(s), %d unchecked" % (len(findings), len(unchecked)))
    return "\n".join(lines) + "\n"


def render_json(findings, unchecked):
    return json.dumps({
        "findings": [{
            "id": f.advisory.id, "severity": f.advisory.severity,
            "package": f.dependency.name, "version": f.dependency.version,
            "ecosystem": f.dependency.ecosystem, "constraint": f.dependency.constraint,
            "source": f.dependency.source, "line": f.dependency.line,
            "fixed": f.advisory.fixed_versions(), "summary": f.advisory.summary,
        } for f in _sorted(findings)],
        "unchecked": [{"package": d.name, "ecosystem": d.ecosystem,
                       "source": d.source} for d in unchecked],
    }, indent=2) + "\n"
