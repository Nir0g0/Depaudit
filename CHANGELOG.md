# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-04-11

### Added
- `depaudit compare` command to diff two dependency manifests with vulnerability context
- `--format` flag with `json` and `markdown` output modes
- `--output` flag to write reports to a file
- `--fix` flag to suggest upgrade commands for vulnerable packages
- Project risk grade (A/C/D/F) based on worst vulnerability severity
- SQLite cache for OSV responses at `~/.depaudit/cache.db` (1h TTL)
- `--no-cache` flag to bypass the local cache
- `depaudit cache stats` and `depaudit cache clear` subcommands
- Pre-commit hook support (`.pre-commit-hooks.yaml`)
- Limitations section in README
- PyPI trusted publishing workflow

## [0.1.0] - 2026-04-09

### Added
- Initial release
- Scan `requirements.txt`, `pyproject.toml`, `package.json`, and `package-lock.json`
- Query the OSV vulnerability database with batched async requests and retries
- Color-coded Rich terminal output with severity ordering
- `--severity` filter to hide lower-severity advisories
- `--file` flag for scanning a specific manifest file
- `--ecosystem` flag to force PyPI or npm
- `--verbose` mode
- GitHub Actions CI across Python 3.11 / 3.12 / 3.13
