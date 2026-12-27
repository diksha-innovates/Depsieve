# Depsieve

Offline dependency pin checker for Python and C++ manifests.

**Status:** early. Parses `requirements.txt`, `vcpkg.json` and CMake `FetchContent_Declare` pins, matches them against a local advisory JSON file, with severity filtering and CI-friendly exit codes. OSV sync is not built yet.

## Problem it solves

Small projects often pin dependencies in `requirements.txt`, `vcpkg.json` or CMake `FetchContent_Declare` calls but never check those pins against known advisories, especially on machines without network access. Depsieve reads the pins and compares them against an advisory file you keep locally, with no network calls and no dependencies beyond the Python standard library.

## How it works

1. **Parse** manifests into `(name, version, ecosystem)` records.
   - `requirements.txt`: only exact `==` / `===` pins are checkable. Ranges, wildcards, `-r` includes, URLs and local paths are reported as unchecked or skipped. Comments, extras, environment markers and `\` line continuations are handled.
   - `vcpkg.json`: versions come from `overrides` (exact) or `version>=` (minimum). Dependencies with neither are reported as unchecked.
   - `CMakeLists.txt` / `*.cmake`: each `FetchContent_Declare(name ...)` becomes a `CMake` dependency. The version comes from `GIT_TAG` (`v1.2.3`, `release-1.2.3`, `1_2_3`) or from the last `X.Y[.Z]` in `URL`. Commit hashes and branch names are reported as unchecked.
2. **Compare** versions with a lenient comparator: numeric release segments, `dev` < `a` < `b` < `rc` < final < `post`, trailing zeros ignored, vcpkg `#port-version` ignored.
3. **Match** against advisories by ecosystem and normalized name. An advisory affects a version if any range satisfies `introduced <= v < fixed` (or `<= last_affected`).
4. **Filter** with `--min-severity SEV` (`low`, `moderate`/`medium`, `high`, `critical`). Advisories with no or unrecognized severity are always kept.
5. **Report** as text or JSON.

Exit codes, for CI:

| Code | Meaning |
|------|---------|
| `0`  | no failing findings |
| `1`  | at least one reported finding at or above `--fail-on SEV` (default: any), or an unchecked dependency with `--fail-on-unchecked` |
| `2`  | input or usage error |

`--fail-on never` always exits `0` on a successful scan (report only).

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

`ecosystem` is `PyPI`, `vcpkg` or `CMake` (matched against the `FetchContent_Declare` name, case-insensitive). A bare list of advisories is also accepted.

## Build and run

Requires Python 3.9+. Nothing to install.

```sh
python3 -m depsieve scan --db examples/advisories.json examples/requirements.txt examples/vcpkg.json examples/CMakeLists.txt
python3 -m depsieve scan --db examples/advisories.json --json examples/requirements.txt
python3 -m depsieve scan --db examples/advisories.json --fail-on high examples/CMakeLists.txt
```

Example output of the first command:

```
HIGH     EXAMPLE-0002 zlib 1.2.13  [examples/vcpkg.json]  fixed: none listed  Example advisory for testing
MODERATE EXAMPLE-0001 requests 2.28.0  [examples/requirements.txt:1]  fixed: 2.31.0  Example advisory for testing
LOW      EXAMPLE-0003 fmt 9.1.0  [examples/CMakeLists.txt:5]  fixed: 10.0.0  Example advisory for testing
SKIP     flask (PyPI): no exact version to check  [examples/requirements.txt]
SKIP     googletest (CMake): no exact version to check  [examples/CMakeLists.txt]
3 finding(s), 2 unchecked
```

The advisories in `examples/` are made up for testing and do not describe real vulnerabilities.

## Tests

```sh
python3 -m unittest discover -s tests -q
```

19 tests, standard library `unittest` only.

## Known limitations

- Version comparison is not full PEP 440 (no epochs, local versions are stripped, only the first pre/post tag is used). Unparseable versions are reported as unchecked.
- `version>=` in vcpkg is a minimum, not the resolved version; it is checked as if it were the installed version. `builtin-baseline` is not resolved.
- Transitive dependencies are not seen; only what the manifest lists.
- No line numbers for vcpkg entries.
- Manifest type is chosen by file name (`CMakeLists.txt`/`.cmake` = CMake, `.json` = vcpkg, other `.txt`/`.in` = requirements).
- CMake parsing is a small tokenizer, not a CMake interpreter: variables (`${FMT_VERSION}`), `ExternalProject_Add`, CPM and `FetchContent_Populate` are not resolved. A `GIT_TAG` given as a variable is reported as unchecked or misread.
- Commit-hash pins cannot be mapped to versions offline and are always unchecked.
- CMake package names are the `FetchContent_Declare` name as written; advisories must use that name.

## Roadmap

- [x] Parse `requirements.txt`
- [x] Parse `vcpkg.json`
- [x] Version range comparison
- [x] Local advisory JSON format and match report (text / JSON)
- [x] Parse CMake `FetchContent_Declare` pins
- [x] Severity filter and CI exit codes (`--min-severity`, `--fail-on`, `--fail-on-unchecked`)
- [ ] Optional, clearly labeled OSV sync command (network)

## License

MIT, see [LICENSE](LICENSE).
