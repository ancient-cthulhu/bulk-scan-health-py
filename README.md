# Veracode Scan Health

Python implementation of Veracode's [`scan_health`](https://github.com/veracode/scan_health) (Go v2.47), including all 31 health checks.

Analyzes scan health across an entire tenant, a specific application, or an individual scan.

**This is not an official Veracode product.**

## Requirements

- Python 3.11+
- Veracode API credentials with Reviewer or Security Lead permissions (Results API access for API users).

```bash
pip install veracode-api-signing requests openpyxl
pip install defusedxml  # Optional: hardened XML parsing
```

## Authentication

Use `~/.veracode/credentials`:

```ini
[default]
veracode_api_key_id = YOUR_API_KEY_ID
veracode_api_key_secret = YOUR_API_KEY_SECRET
```

Alternatively, set `VERACODE_API_KEY_ID` and `VERACODE_API_KEY_SECRET`.

## Usage

### Tenant-wide scans

```bash
python scan_health.py --dry-run
python scan_health.py
python scan_health.py --include-sandboxes --region eu
python scan_health.py --app-name-filter "^Pay" --max-apps 10
```

Analyzes application profiles across the tenant. Produces Excel/CSV/JSON reports, HTML dashboards, snapshots, and checkpoints. Interrupted runs can resume within 72 hours; use `--restart` to start over.

### Application scans

```bash
python scan_health.py --app "Payments API"
python scan_health.py --app-id <app_id> --history 25
python scan_health.py --app "Payments API" --sandbox "feature-x"
```

Supports application names, IDs, platform links, and sandboxes.

### Individual scans

```bash
python scan_health.py --scan "<Veracode scan URL>"
python scan_health.py --scan <build_id>
python scan_health.py --scan <build_id> --history 0
```

`--sast` is an alias for `--scan`.

Application and scan URLs can be copied from the Veracode Platform. Both `#` and `?loc=` URL formats are supported. Commercial and EU regions are supported; FedRAMP is not.

## Reports and output

Default output directory:

```text
scan_health_output/
├── tenant/<region>/<timestamp>/
├── apps/<app>_<id>/<timestamp>/
├── history/
└── cache/
```

Application and scan runs produce:

- `report.html`: Self-contained interactive report with verdicts, ranked recommendations, scan trends, findings, and check results.
- `report.json`: Stable schema 1.0 output.
- PDF: Available through the HTML report's browser print function.
- Tables: Can be copied directly into Excel, Sheets, Word, or email.

Tenant runs produce:

- **Excel:** Executive Dashboard, App Heatmap, Issue Heatmap, Scan Health Summary, Recommendations, Tenant Aggregation, Tenant Overview, and Trends.
- **CSV/JSON:** Equivalent structured report data.
- **HTML dashboard:** Health findings, fix lists, heatmaps, team/business-unit grouping, and trends.
- **Snapshots:** Used for historical tenant comparisons.

History and cache files contain application and flaw data. On Linux/macOS, they are restricted to the current user. Use `--no-cache` to disable caching.

## Rate limiting and reliability

Veracode API limits are paced independently by endpoint class:

| API category | Limit per IP |
|---|---:|
| Detailed report and other Results XML APIs | 80/min |
| Other XML APIs | 250/min |
| REST APIs | 500/min |

The default `--rate-budget 70` uses 70% of each limit. A policy profile requires approximately four API calls, resulting in roughly 56 profiles per minute.

`--parallel` improves throughput by hiding slow responses; it does not increase API limits. Retries use fresh HMAC signatures.

For large applications, detailed reports can take several minutes. Failed or slow reports fall back to `summaryreport.do`, with checks marked as not run. Older builds automatically use summary reports after failures or requests exceeding two minutes. Use `--history-mode light` to use this approach from the start.

Invalid links, authentication failures, and unreachable APIs are handled before or during resolution. Unresolved applications/scans exit with code `2`.

## Bulk options

| Option | Default | Description |
|---|---|---|
| `--out-dir` | `./scan_health_output` | Root output directory |
| `--output` | Run folder | Explicit main output path |
| `--output-format` | `xlsx` | `xlsx`, `csv`, or `json` |
| `--region` | `commercial` | `commercial` or `eu` |
| `--rate-budget` | `70` | Percentage of API limits to use |
| `--parallel` | `8` | Worker threads |
| `--max-retries` | `8` | Maximum 5xx retries |
| `--retry-backoff` | `2.0` | Retry backoff factor |
| `--timeout` | `120` | HTTP timeout in seconds |
| `--report-timeout` | `600` | Report API read timeout |
| `--auth-retry-window` | `3600` | 401/403 retry window in seconds |
| `--max-apps` | `0` | Maximum applications; 0 means all |
| `--app-name-filter` | — | Regex filter for application names |
| `--include-sandboxes` | Off | Include sandbox scans |
| `--skip-no-scan` | Off | Skip apps without policy scans |
| `--skip-checks` | — | Skip selected check numbers |
| `--detail` | `csv` | Module/file details: `csv`, `xlsx`, or `none` |
| `--no-dashboard` | Off | Skip dashboard sheets |
| `--dashboard-output` | — | Separate dashboard workbook |
| `--previous-report` | — | Previous workbook for app trends |
| `--snapshot-dir` | `history/tenant` | Snapshot directory |
| `--no-snapshot` | Off | Disable snapshots |
| `--keep-snapshots` | `0` | Number of snapshots to retain; 0 means all |
| `--trend-window` | `12` | Snapshots included in tenant trends |
| `--no-html` | Off | Skip tenant HTML report |
| `--checkpoint` | Output checkpoint | Checkpoint file path |
| `--restart` | Off | Start a fresh run |
| `--dry-run` | Off | List profiles and estimate runtime |
| `--log-level` | `INFO` | `DEBUG`, `INFO`, or `WARNING` |

**Application and scan options:** `--app`, `--app-id`, `--app-guid`, `--sandbox`, `--scan`, `--history`, `--history-since`, `--history-mode`, `--formats`, `--report-dir`, and `--hide-teams`.

Run `python scan_health.py --help` for details.

## Health checks

All 31 checks from the original Go implementation are included.

| # | Check | Severity | What it detects |
|---:|---|---|---|
| 1 | `ignoreJunkFiles` | Medium | Unnecessary uploaded files |
| 2 | `thirdParty` | Medium | Third-party libraries used as entry points |
| 3 | `flawCount` | Medium | Zero or more than 2,500 flaws |
| 4 | `fatalErrors` | High | Missing PDBs, Java binaries, nested JARs |
| 5 | `unscannableJava` | High | Java modules with fatal errors |
| 6 | `detectUnwantedFiles` | Medium | Archives, scripts, installers, `.pyc`, ClickOnce |
| 7 | `nestedArchives` | High | Archives inside archives |
| 8 | `missingPrecompiled` | High | ASP.NET views not precompiled |
| 9 | `missingSCA` | Medium | Missing SCA results |
| 10 | `unselectedJS` | Medium | Unselected JavaScript modules |
| 11 | `unexpectedSource` | High | Source code uploaded instead of binaries |
| 12 | `missingSupporting` | Medium | Missing supporting files |
| 13 | `missingDebug` | Medium | .NET modules without PDBs |
| 14 | `unsupportedPlatform` | High | Unsupported compiler or platform |
| 15 | `gradleWrapper` | High | Selected `gradle-wrapper.jar` |
| 16 | `sensitiveFiles` | High | Keys, certificates, secrets, Office files, notebooks |
| 17 | `repositories` | Medium | Uploaded Git repositories |
| 18 | `nodeModules` | Medium | Uploaded `node_modules` |
| 19 | `testingArtefacts` | High/Medium | Test frameworks and mocks |
| 20 | `tooManyFiles` | Medium | More than 10,000 files |
| 21 | `excessMicrosoft` | Medium | .NET Roslyn components |
| 22 | `looseClassFiles` | Medium | Loose Java `.class` files |
| 23 | `goWorkspace` | Medium | Go workspace files |
| 24 | `unselectedFirstParty` | Medium | Unselected first-party modules |
| 25 | `overScanning` | Medium | Overlapping selected modules |
| 26 | `dependenciesSelected` | Medium | Dependencies used as entry points |
| 27 | `duplicateFiles` | High/Medium | Duplicate file names |
| 28 | `minifiedJS` | Medium | Minified JavaScript |
| 29 | `moduleCount` | Medium | More than 500 modules or 100 selected |
| 30 | `regularScans` | Medium | No scan within 30 days |
| 31 | `analysisSize` | Medium | More than 500 MB analysed or 1 GB of modules |

## Classification

Priority is based on the impact on scan results:

- **P1:** Code not scanned (high severity), sensitive files or Git repositories uploaded, or Very High flaws left open.
- **P2:** Other unscanned code, unnecessary code analysed, likely misconfiguration, stale results, or unmet policy.
- **P3:** Scan performance issues only.

Effort estimates: **Small** (packaging), **Medium** (build changes), and **Large** (code or toolchain changes).

Scan health and vulnerability findings are separate measurements. A healthy scan does not mean an application has no vulnerabilities.

- Applications without published scans are classified as **Unknown**, not healthy.
- Only `accepted` mitigations close a flaw.
- Failed API retrievals are classified as **Error**, never clean.

## API usage

Uses:

- REST: `/appsec/v1/applications`
- XML: `getbuildinfo`, `detailedreport`, `getfilelist`, `getprescanresults`
- Fallback: `getbuildlist`
- Sandboxes: `getsandboxlist`

Approximately four API calls are required per profile.

## Differences from the original Go tool

Additional Python implementation features:

- Tenant-wide bulk analysis.
- Excel, CSV, and JSON exports.
- Dashboards and historical trends.
- Checkpointing and resume support.
- Per-endpoint rate limiting.
- Selectively skippable checks.

Not implemented: scan comparison, self-update, and automatic region detection. Set `--region` explicitly.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Successful run |
| `1` | Authentication or fatal API error |
| `2` | Usage error or unresolved application/scan |
| `3` | Report write failure |
| `130` | Interrupted |

Partial reports are written for exit codes `1` and `130`, where possible.

## Repository structure

```text
scan_health.py   Entry point
helpers/         Reporting, analytics, rendering, and layout
tests/           Pytest tests and offline fixtures
```

## License

MIT, matching the original Go project. No support or warranty.
