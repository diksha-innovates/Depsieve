"""Command line: python3 -m depsieve scan --db advisories.json FILE..."""

import argparse
import sys

from .advisories import load_advisories, match
from .parsers import parse_file
from .report import SEVERITIES, at_least, render_json, render_text


def main(argv=None):
    ap = argparse.ArgumentParser(prog="depsieve",
                                 description="Offline dependency pin checker.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="check manifests against a local advisory file")
    scan.add_argument("files", nargs="+", help="requirements.txt, vcpkg.json or CMakeLists.txt")
    scan.add_argument("--db", required=True, help="local advisory JSON file")
    scan.add_argument("--json", action="store_true", help="emit JSON report")
    sev = [s.lower() for s in SEVERITIES] + list(SEVERITIES)
    scan.add_argument("--min-severity", choices=sev, metavar="SEV",
                      help="only report findings at or above SEV "
                           "(low, moderate, high, critical)")
    scan.add_argument("--fail-on", choices=sev + ["never"], metavar="SEV",
                      help="exit 1 only for findings at or above SEV; "
                           "'never' always exits 0 (default: any reported finding)")
    scan.add_argument("--fail-on-unchecked", action="store_true",
                      help="also exit 1 when some dependency could not be checked")
    args = ap.parse_args(argv)
    try:
        advisories = load_advisories(args.db)
        deps = []
        for path in args.files:
            deps.extend(parse_file(path))
    except (OSError, ValueError) as exc:
        print("depsieve: error: %s" % exc, file=sys.stderr)
        return 2
    findings, unchecked = match(deps, advisories)
    findings = at_least(findings, args.min_severity)
    out = render_json if args.json else render_text
    sys.stdout.write(out(findings, unchecked))
    if args.fail_on == "never":
        failing = []
    else:
        failing = at_least(findings, args.fail_on)
    return 1 if failing or (args.fail_on_unchecked and unchecked) else 0


if __name__ == "__main__":
    sys.exit(main())
