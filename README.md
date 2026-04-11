# depaudit

> Scan your project dependencies for known vulnerabilities.

[![CI](https://github.com/Nir0g0/Depaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Nir0g0/Depaudit/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

`depaudit` is a small command-line tool that reads your project's dependency
manifests, queries the [OSV vulnerability database](https://osv.dev), and
prints a colorized report of anything affected by a known advisory. It exits
non-zero when vulnerabilities are found, so it slots cleanly into CI.

## Features

- Scans `requirements.txt`, `pyproject.toml`, `package.json`, and `package-lock.json`
- Batched async queries to the [OSV](https://osv.dev) vulnerability database with retries
- Color-coded terminal output with severity ordering (Rich tables)
- JSON and Markdown output formats for CI integration
- Local SQLite cache so repeat scans skip the network
- Diff two manifests to see which vulnerabilities were fixed or introduced
- Suggested upgrade commands for vulnerable packages
- Pre-commit hook support

## Install

```bash
pip install depaudit
```

For local development:

```bash
git clone https://github.com/Nir0g0/Depaudit.git
cd Depaudit
pip install -e ".[dev]"
```

## Quick start

Run it against the current directory:

```bash
depaudit scan .
```

Or point it at a specific manifest file:

```bash
depaudit scan --file ./requirements.txt
```

Sample run against a deliberately vulnerable fixture:

```
                                         Vulnerabilities
+------------------------------------------------------------------------------------------------+
| Package  | Version | Vulnerability       | Severity | Fixed In                                 |
|----------+---------+---------------------+----------+------------------------------------------|
| requests | 2.19.0  | GHSA-x84v-xcm2-53pg | HIGH     | 2.20.0                                   |
|          |         | GHSA-9hjg-9r4m-mvj7 | MEDIUM   | 2.32.4                                   |
|          |         | GHSA-j8r2-6x86-q33q | MEDIUM   | 2.31.0                                   |
|----------+---------+---------------------+----------+------------------------------------------|
| urllib3  | 1.24.1  | GHSA-mh33-7rrq-662w | HIGH     | 1.24.2                                   |
|          |         | GHSA-34jh-p97f-mpxf | MEDIUM   | 1.26.19                                  |
|----------+---------+---------------------+----------+------------------------------------------|
| flask    | 0.12.2  | GHSA-562c-5r94-xh97 | HIGH     | 0.12.3                                   |
|          |         | GHSA-m2qf-hxjv-5gpq | HIGH     | 2.3.2                                    |
|----------+---------+---------------------+----------+------------------------------------------|
| pyyaml   | 5.3     | GHSA-6757-jp84-gxfx | CRITICAL | 5.3.1                                    |
|          |         | GHSA-8q59-q68h-6hv4 | CRITICAL | 5.4                                      |
+------------------------------------------------------------------------------------------------+
Found 36 vulnerabilities in 4 packages (4 total packages scanned)
```

(In a real terminal severities are color-coded: CRITICAL red, HIGH bright red,
MEDIUM yellow, LOW green.)

## CLI

```
depaudit scan [PATH] [OPTIONS]
```

| Flag                                    | Description                                              |
|-----------------------------------------|----------------------------------------------------------|
| `PATH`                                  | Project directory to scan (default: `.`)                 |
| `--file`, `-f PATH`                     | Scan a specific manifest file instead of auto-detecting  |
| `--severity {critical|high|medium|low}` | Only show advisories at or above the given severity      |
| `--ecosystem {pypi|npm|auto}`           | Force the ecosystem instead of auto-detecting            |
| `--format {table|json|markdown}`        | Output format (default: `table`)                         |
| `--output`, `-o PATH`                   | Write report to file (requires `json` or `markdown`)     |
| `--fix`                                 | Show suggested upgrade commands for vulnerable packages  |
| `--no-cache`                            | Bypass the local cache and always fetch fresh OSV data   |
| `--verbose`                             | Show parser selection and API call debug info            |
| `--version`                             | Print the depaudit version                               |
| `--help`                                | Show help                                                |

Exit codes:

- `0` - no known vulnerabilities found
- `1` - vulnerabilities found (or parser/usage error)
- `2` - OSV API error / network failure

### Cache

OSV responses are cached locally in a small SQLite database at
`~/.depaudit/cache.db` so repeat scans of the same project don't re-hit the
network. Vulnerability entries have a 1-hour TTL; registry lookups have a
6-hour TTL. The cache is created lazily on first scan.

```bash
depaudit cache stats      # show entry counts, location, and DB size
depaudit cache clear      # drop every cached entry
depaudit scan . --no-cache  # bypass the cache for one run
```

### Compare manifests

Diff two dependency files and see what changed, including which vulnerabilities
were fixed or introduced:

```bash
depaudit compare requirements-old.txt requirements-new.txt
```

### Output formats

```bash
depaudit scan . --format json                          # structured JSON to stdout
depaudit scan . --format markdown --output report.md   # write a Markdown report
```

### Fix suggestions

```bash
depaudit scan . --fix   # print upgrade commands for vulnerable packages
```

## Pre-commit hook

Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Nir0g0/Depaudit
    rev: v0.2.0
    hooks:
      - id: depaudit
```

## Supported manifests

- `requirements.txt` (pip)
- `pyproject.toml` (PEP 621 `[project.dependencies]`)
- `package.json` and `package-lock.json` (npm; lockfile versions are preferred when present)

When `--file` is supplied, the parser is inferred from the filename:
`requirements*.txt`, `pyproject.toml`, or `package*.json`. Otherwise depaudit
auto-detects every supported manifest in the directory and merges the results.

## How it works

For each pinned dependency, depaudit first checks the local SQLite cache. On
a miss, it issues a batch request to OSV's `/v1/querybatch` endpoint, then
fetches the full advisory record for any packages with hits via `/v1/query`.
Requests are made concurrently with `httpx.AsyncClient` and retried on
transient errors, and the full response (including "no vulnerabilities"
verdicts) is written back to the cache so the next scan can skip the network
entirely. Severities are normalized to a single
`CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN` scale so the renderer can
color-code them consistently.

## Limitations

depaudit scans dependency **metadata** against known vulnerability databases. It does not:

- Analyze your source code for vulnerabilities
- Resolve transitive dependencies - it checks what's declared in your manifest files
- Replace a full security audit or penetration test
- Guarantee a package is safe just because no CVE exists for it

It's a fast first line of defense, not a complete security solution.

## Development

```bash
pip install -e ".[dev]"
pytest               # ~8s
ruff check .         # lint
```

CI runs the same checks across Python 3.11, 3.12, and 3.13 on every push and
pull request - see [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## License

MIT - see [LICENSE](LICENSE).
