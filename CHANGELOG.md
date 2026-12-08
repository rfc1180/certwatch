# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-09

### Added
- `--quiet` one-line summary output (`<host> <status> <days>d <issuer>`) for scripts and cron jobs.
- ANSI color status highlighting in interactive terminal tables with standard [`NO_COLOR`](https://no-color.org/) and `TERM=dumb` support.
- Ready-to-run sample target list in `examples/domains.txt`.
- Unit and CLI tests covering `--quiet`, flag conflict validation, `NO_COLOR`, and ANSI table alignment.
- Project documentation: `CHANGELOG.md`, `CONTRIBUTING.md`, and GitHub issue templates.

## [0.1.0] - 2026-12-08

### Added
- Initial release of `certwatch`, a zero-dependency Go CLI for concurrent TLS/SSL certificate inspection.
- Table, JSON (`--json`), and CSV (`--csv`) output formats.
- Target input via positional arguments, `--file`, or `stdin`.
- Configurable `--warn-days`, `--fail-days`, `--concurrency`, `--timeout`, and `--strict` CI exit codes.
- Automated GitHub Actions CI (`go vet`, `go test -race`) and cross-platform release builds.

[0.2.0]: https://github.com/rfc1180/certwatch/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/rfc1180/certwatch/releases/tag/v0.1.0
