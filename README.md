# osv-lockcheck

Offline-first vulnerability checker for Python and JavaScript lockfiles. It matches every pinned package against [OSV](https://osv.dev) data stored in a local SQLite index, then ranks what it finds by exploit evidence: CISA KEV first, then FIRST EPSS, then CVSS severity.

- Reads 7 lockfile formats and keeps the dependency path for each package (`flask > jinja2 > markupsafe`).
- Its version matching is self-contained: PEP 440 comes from `packaging`, and npm semver is implemented here and property-tested.
- Shows the fixed version for each finding and the smallest upgrade that clears every finding for that package.
- Writes a table, JSON, SARIF 2.1.0 or a single-file HTML report, and returns CI exit codes (`--fail-on kev|high|any`).
- Runs offline once synced. `--online` uses the keyless OSV API instead.

```mermaid
flowchart LR
    subgraph sync["osv-lockcheck sync (network, once a day)"]
        Z["OSV all.zip<br/>PyPI, npm"] -->|stream to disk,<br/>read one entry at a time| DB[("local SQLite<br/>package -> vulns + ranges")]
        K["CISA KEV JSON"] --> DB
        E["FIRST EPSS CSV.gz<br/>(or kev-radar priority.json)"] --> DB
    end
    subgraph scan["osv-lockcheck scan (offline)"]
        L["lockfiles"] --> P["parsers<br/>name, version, direct/transitive, path"]
        P --> M["range matcher<br/>PEP 440 / semver"]
        DB --> M
        M --> G["group aliases<br/>PYSEC + GHSA + CVE"]
        G --> R["rank: KEV > EPSS >= 0.1 > CVSS > rest"]
        R --> H["reach hint<br/>(Python import grep)"]
        H --> O["table / JSON / SARIF / HTML<br/>exit code"]
    end
    API["api.osv.dev querybatch"] -. "--online" .-> M
```

## Supported lockfiles

| File | Ecosystem | Direct vs transitive from | Notes |
|---|---|---|---|
| `requirements*.txt` | PyPI | pip-compile `# via` comments; otherwise all direct | Only `==` / `===` pins are checked; other lines are listed as **unpinned** |
| `poetry.lock` | PyPI | `pyproject.toml` beside it (Poetry or PEP 621 tables) | Falls back to "nothing depends on it" |
| `uv.lock` | PyPI | the editable/virtual project entry | Extras and dev groups count as direct |
| `Pipfile.lock` | PyPI | `Pipfile` beside it | `default` and `develop`; git/path entries are unpinned |
| `package-lock.json` v2, v3 (and `npm-shrinkwrap.json`) | npm | root `""` entry and workspaces | Resolves nested `node_modules` the way Node does; v1 is rejected |
| `pnpm-lock.yaml` v5, v6, v9 | npm | `importers` | Peer suffixes like `(react@18)` stripped; uses `snapshots` in v9 |
| `yarn.lock` v1 | npm | `package.json` beside it | Yarn berry (v2+) is rejected |

## Install

```bash
pip install git+https://github.com/chasebuilds/osv-lockcheck
```

Python 3.11 or newer. The only runtime dependency is `packaging`.

## Usage

```bash
# 1. Build the local index (about 260 MB of downloads, streamed; see "Sync cost")
osv-lockcheck sync --ecosystem PyPI npm

# 2. Scan a lockfile or a whole repo
osv-lockcheck scan .
osv-lockcheck scan requirements.txt --format json -o scan.json
osv-lockcheck scan . --format sarif -o osv.sarif
osv-lockcheck scan . --format html -o report.html

# 3. Look at one advisory
osv-lockcheck explain GHSA-x84v-xcm2-53pg

# No local index? Ask the OSV API directly
osv-lockcheck scan . --online
```

Options worth knowing:

| Flag | Meaning |
|---|---|
| `--fail-on kev` | exit 1 if any finding is in CISA KEV |
| `--fail-on high` | exit 1 for KEV, EPSS >= 0.1, or CVSS high/critical |
| `--fail-on any` | exit 1 for any finding |
| `--signals kev-radar` (sync) | take KEV and EPSS from kev-radar instead of the CISA and FIRST feeds |
| `--cache-dir DIR` | where `osv.sqlite` lives (default: `%LOCALAPPDATA%\osv-lockcheck` or `~/.cache/osv-lockcheck`, or `$OSV_LOCKCHECK_CACHE`) |
| `--no-reach` | skip the Python import grep |

Exit codes: `0` clean (or under the `--fail-on` bar), `1` findings at or above the bar, `2` usage, network or disk error.

Example output for the demo lockfiles in `examples/`:

```text
$ osv-lockcheck scan examples --fail-on kev
osv-lockcheck 0.1.0  mode=offline  signals=official
2 lockfile(s), 23 packages, 250 finding(s) in 20 package(s), 1 unpinned

TIER      PACKAGE           ID                   SEV            EPSS   FIXED          UPGRADE  DEP         REACH*
KEV       pillow@6.2.0      GHSA-j7hp-h8jx-5ppr  HIGH 8.8       1.000  10.0.1         13.0.0   direct      not imported
EPSS      django@2.2.0      GHSA-6c3j-c64m-qhgq  MEDIUM 6.1     0.868  2.2.2          5.2.17   direct      not imported
EPSS      django@2.2.0      GHSA-hmr4-m2h5-33qx  CRITICAL 9.8   0.656  2.2.10, 3.0.3  5.2.17   direct      not imported
...
CRITICAL  minimist@0.0.8    GHSA-xvch-5gv4-984h  CRITICAL 9.8   0.046  0.2.4          0.2.4    transitive  n/a
HIGH      requests@2.19.1   GHSA-x84v-xcm2-53pg  HIGH 7.5       0.069  2.20.0         2.33.0   direct      imported directly
...
* REACH is a heuristic: grep of the project's own imports, not call-graph reachability.
$ echo $?
1
```

(The real table also has a `LOCKFILE` column with `path:line`; it is trimmed here. Numbers are from 2026-12-04 data.)

### CI example (GitHub Actions)

```yaml
name: deps
on: [push, pull_request]
jobs:
  osv:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.14"
      - run: pip install git+https://github.com/chasebuilds/osv-lockcheck
      - uses: actions/cache@v4
        with:
          path: ~/.cache/osv-lockcheck
          key: osv-${{ github.run_id }}
          restore-keys: osv-
      - run: osv-lockcheck sync --ecosystem PyPI npm
      - run: osv-lockcheck scan . --format sarif -o osv.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: osv.sarif
      - run: osv-lockcheck scan . --fail-on high
```

For a quick check with no cache, swap the sync step for `osv-lockcheck scan . --online --fail-on high`.

## How findings are ranked

1. **KEV**: one of the advisory's CVE aliases is in the CISA Known Exploited Vulnerabilities catalog.
2. **EPSS**: FIRST EPSS score is 0.1 or higher (a 10% or higher chance of exploitation in the next 30 days).
3. **CVSS severity**: critical, high, medium, low. The score comes from the advisory's CVSS v3 vector (computed here). If there is no v3 vector, the GHSA database label is used.
4. **Rest**: no severity data.

Within a tier, findings sort by EPSS, then CVSS. Advisories that share an alias, such as a PYSEC and a GHSA entry for the same CVE, are merged into one finding. Every raw id is kept in `ids`.

**Minimal upgrade**: for each vulnerable package, the tool tries each `fixed` version above the current one, smallest first. It picks the first that no matched advisory still covers. If an advisory has no fix, the column says so and shows `> last_affected` when the advisory gives one.

**Reachability hint (heuristic)**: for Python packages the scanner greps the project's own `.py` files next to the lockfile for `import x` and `from x import y`. It labels each finding *imported directly*, *only transitive*, or *not imported*. This is **not call-graph reachability**. An import does not mean the vulnerable function runs. A missing import does not prove it never runs, because plugins, entry points and dynamic imports slip past a grep. Use it to order work, never to dismiss a finding.

## Works with kev-radar

[kev-radar](https://chasebuilds.github.io/kev-radar/) publishes a daily joined KEV + EPSS ranking as `data/priority.json`. `osv-lockcheck sync --signals kev-radar` loads that file (about 1.6 MB) instead of the CISA feed and the full EPSS CSV (about 2 MB gzipped, 300k rows). kev-radar only lists KEV entries and the top EPSS band. So with this source, a CVE that is missing means "not in KEV, EPSS below kev-radar's cut", and the scan can still place it by CVSS. Use the default `official` source if you need an EPSS number for every CVE.

## Agreement with the OSV API

`scripts/agreement.py` scans each lockfile twice: once against the local index with this tool's own range matcher, and once through `api.osv.dev/v1/querybatch`. It then compares the raw OSV ids per package, before alias grouping. It was run once on 2026-12-04, with the index synced the same day:

| Lockfiles | Pinned packages | OSV API ids | Offline ids | Same | Missed | Extra |
|---|---:|---:|---:|---:|---:|---:|
| `examples/python/requirements.txt` (requests, jinja2, urllib3, django, pillow, ...) | 11 | 331 | 331 | 331 | 0 | 0 |
| `examples/node/package-lock.json` (lodash, minimist x2, axios, express, qs, handlebars, ...) | 11 | 67 | 67 | 67 | 0 | 0 |
| All 10 test fixtures (every supported format) | 36 | 215 | 215 | 215 | 0 | 0 |
| **Total** | **58** | **613** | **613** | **613** | **0** | **0** |

A full `scan examples` run in both modes gave the same 250 grouped findings and the same tiers. The only difference was the *minimal upgrade* for a few packages, such as axios. Online mode only sees the advisories that match the current version, so it cannot tell when a candidate fix falls inside a different advisory's range. Offline mode checks every advisory for the package, which makes its suggestion the safer one. Only the summary is committed here, not the data. Agreement can drift as OSV changes between a sync and an API call.

## Sync cost

Measured on 2026-12-04 on a Windows desktop, with `osv-lockcheck sync --ecosystem PyPI npm` (official KEV + EPSS signals):

| | PyPI | npm | Signals | Total |
|---|---:|---:|---:|---:|
| Download (`all.zip` / feeds) | 38 MB | 223 MB | about 3 MB | 264 MB |
| Advisories indexed | 27,169 | 233,654 | 1,811 KEV, 418,760 EPSS | |
| Final `osv.sqlite` | | | | **136 MB** |
| Wall time | | | | 29 s |
| Peak RAM (process peak working set) | | | | **190 MB** |

Each zip is streamed to disk in 1 MB chunks, then read one JSON entry at a time and deleted after indexing (pass `--keep-zip` to keep it). Peak disk use during sync is therefore the database plus the one zip in flight, about 360 MB. Most of the peak RAM is the zip's central directory: npm's zip has 233k entries, and Python's `zipfile` loads its directory into memory. Zips over 300 MB are skipped with a message. The index lives in the user cache dir, never in the repo.

## Limits

- **Ecosystems**: PyPI and npm only. Lockfiles for other ecosystems are not read.
- **Pins only**: a `requirements.txt` line without `==` is listed as unpinned, not resolved. Manifests (`pyproject.toml`, `package.json`) are only read to tell direct deps from transitive ones.
- **Freshness**: offline results are as current as the last `sync`. OSV rebuilds the zips several times a day.
- **Range types**: ECOSYSTEM and SEMVER ranges and `versions[]` lists are evaluated. GIT ranges are ignored, because lockfiles pin registry versions, not commits.
- **Severity**: CVSS v4-only advisories fall back to the database label, or *unrated*.
- **Online mode** trusts the API's match list. Its *minimal upgrade* only checks the advisories that hit the current version (see above).
- **Reachability** is an import grep for Python only (see above). npm findings show `n/a`.
- **YAML**: `pnpm-lock.yaml` is read with a small built-in block-YAML reader to stay dependency-free. It handles the lockfile layouts pnpm writes, not arbitrary YAML.
- **Not supported**: `package-lock.json` v1, Yarn berry, `bun.lockb`, conda, Pipenv `Pipfile` without its lock.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
```

Tests use only small hand-written lockfiles and OSV records, so they need no network. The comparator property tests use seeded random generation from the standard library. `scripts/agreement.py` is the one script that needs the network. It produced the table above.

## Related projects

- [sbom-diff](https://github.com/chasebuilds/sbom-diff): diffs CycloneDX and SPDX SBOMs between releases and checks license policy. Use osv-lockcheck for vulnerabilities, sbom-diff for what changed.
- [gha-lint](https://github.com/chasebuilds/gha-lint): offline GitHub Actions workflow security linter
- [patch-sla](https://github.com/chasebuilds/patch-sla): vulnerability remediation SLA tracker

## License

MIT, see [LICENSE](LICENSE).
