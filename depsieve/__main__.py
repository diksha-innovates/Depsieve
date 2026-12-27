"""Command line: python3 -m depsieve scan --db advisories.json FILE..."""

import argparse
import sys

from .advisories import load_advisories, match
from .parsers import parse_file
from .report import render_json, render_text


def main(argv=None):
    ap = argparse.ArgumentParser(prog="depsieve",
                                 description="Offline dependency pin checker.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="check manifests against a local advisory file")
    scan.add_argument("files", nargs="+", help="requirements.txt or vcpkg.json")
    scan.add_argument("--db", required=True, help="local advisory JSON file")
    scan.add_argument("--json", action="store_true", help="emit JSON report")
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
    out = render_json if args.json else render_text
    sys.stdout.write(out(findings, unchecked))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
