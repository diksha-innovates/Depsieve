# Depsieve

Offline dependency pin checker for Python and C++ manifests.

**Status:** early. Parses `requirements.txt` and `vcpkg.json`, matches pins against a local advisory JSON file. CMake support and OSV sync are not built yet.

## Problem it solves

Small projects often pin dependencies in `requirements.txt` or `vcpkg.json` but never check those pins against known advisories, especially on machines without network access. Depsieve reads the pins and compares them against an advisory file you keep locally, with no network calls and no dependencies beyond the Python standard library.

## How it works

1. **Parse** manifests into `(name, version, ecosystem)` records.
   - `requirements.txt`: only exact `==` / `===` pins are checkable. Ranges, wildcards, `-r` includes, URLs and local paths are reported as unchecked or skipped. Comments, extras, environment markers and `\` line continuations are handled.
   - `vcpkg.json`: versions come from `overrides` (exact) or `version>=` (minimum). Dependencies with neither are reported as unchecked.
2. **Compare** versions with a lenient comparator: numeric release segments, `dev` < `a` < `b` < `rc` < final < `post`, trailing zeros ignored, vcpkg `#port-version` ignored.
3. **Match** against advisories by ecosystem and normalized name. An advisory affects a version if any range satisfies `introduced <= v < fixed` (or `<= last_affected`).
4. **Report** as text or JSON. Exit code `0` = clean, `1` = findings, `2` = input error.

Advisory file format (OSV-like):

```json
{
  "advisories": [
    {"id": "EXAMPLE-0001", "package": "requests", "ecosystem": "PyPI",
     "severity": "MODERATE", "summary": "...",
     "affected": [{"introduced": "0", "fixed": "2.31.0"}]}
  ]
}
```

`ecosystem` is `PyPI` or `vcpkg`. A bare list of advisories is also accepted.

## Build and run

Requires Python 3.9+. Nothing to install.

```sh
python3 -m depsieve scan --db examples/advisories.json examples/requirements.txt examples/vcpkg.json
python3 -m depsieve scan --db examples/advisories.json --json examples/requirements.txt
```

Example output:

```
HIGH     EXAMPLE-0002 zlib 1.2.13  [examples/vcpkg.json]  fixed: none listed  Example advisory for testing
MODERATE EXAMPLE-0001 requests 2.28.0  [examples/requirements.txt:1]  fixed: 2.31.0  Example advisory for testing
SKIP     flask (PyPI): no exact version to check  [examples/requirements.txt]
2 finding(s), 1 unchecked
```

The advisories in `examples/` are made up for testing and do not describe real vulnerabilities.

## Tests

```sh
python3 -m unittest discover -s tests -q
```

11 tests, standard library `unittest` only.

## Known limitations

- Version comparison is not full PEP 440 (no epochs, local versions are stripped, only the first pre/post tag is used). Unparseable versions are reported as unchecked.
- `version>=` in vcpkg is a minimum, not the resolved version; it is checked as if it were the installed version. `builtin-baseline` is not resolved.
- Transitive dependencies are not seen; only what the manifest lists.
- No line numbers for vcpkg entries.
- Manifest type is chosen by file extension (`.json` = vcpkg, `.txt`/`.in` = requirements).

## Roadmap

- [x] Parse `requirements.txt`
- [x] Parse `vcpkg.json`
- [x] Version range comparison
- [x] Local advisory JSON format and match report (text / JSON)
- [ ] Parse CMake `FetchContent_Declare` pins
- [ ] Optional, clearly labeled OSV sync command (network)

## License

MIT, see [LICENSE](LICENSE).
