# certwatch

[![CI](https://github.com/rfc1180/certwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/certwatch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A zero-dependency Go CLI to audit TLS/SSL certificates, chains, and expiry dates in bulk.

```text
$ certwatch example.com api.example.com:8443 staging.example.com legacy.example.com
STATUS  TARGET                SUBJECT              ISSUER        TLS      EXPIRES     DAYS  CHAIN  NOTES
✓ OK    example.com           example.com          R11           TLS 1.3  2026-09-14  88    2      -
✓ OK    api.example.com:8443  *.example.com        E5            TLS 1.3  2026-08-22  65    2      -
⚠ WARN  staging.example.com   staging.example.com  R11           TLS 1.3  2026-07-08  20    2      expires in 20d (<= 30d)
✗ FAIL  legacy.example.com    legacy.example.com   ZeroSSL RSA   TLS 1.2  2026-06-12  -6    3      expired
```

## Features

- **Zero external dependencies** — built solely on Go's standard library (`crypto/tls`, `crypto/x509`).
- **Concurrent bulk inspection** — check hundreds of hosts from arguments, a file (`--file`), or `stdin` while preserving input order.
- **Deep certificate diagnostics** — inspects subject CN, SANs (DNS & IP), issuer, TLS version, cipher suite, validity window, days remaining, chain length, self-signed status, expiry, and hostname mismatches.
- **CI / monitoring ready** — configurable `--warn-days`, `--fail-days`, and `--strict` exit codes, plus `--quiet`, `--json`, and `--csv` output (honors [`NO_COLOR`](https://no-color.org/)).

## Install

Download a prebuilt macOS/Linux binary from [GitHub Releases](https://github.com/rfc1180/certwatch/releases/latest), or install with Go:

```sh
# Homebrew (macOS / Linux)
brew install rfc1180/tap/certwatch

# Or Go
go install github.com/rfc1180/certwatch@latest
```

Or build from source:

```sh
git clone https://github.com/rfc1180/certwatch.git
cd certwatch
go build -o certwatch .
```

## Usage

```sh
# Inspect one or more hosts (defaults to port 443)
certwatch example.com api.example.com:8443

# Read targets from a file (ignores blank lines and # comments)
certwatch --file examples/domains.txt --concurrency 20

# Compact one-line summary for scripts and cron jobs
certwatch --file examples/domains.txt --quiet

# Read targets from stdin and output JSON
printf "example.com\napi.example.com:8443\n" | certwatch --json

# Export to CSV
certwatch --file examples/domains.txt --csv > report.csv

# Use as a CI / cron monitoring gate
certwatch --file prod-domains.txt --warn-days 30 --fail-days 14 --strict
```

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--file` | `""` | Read targets from a file (one per line, `-` for stdin) |
| `--concurrency` | `10` | Maximum concurrent TLS connections |
| `--timeout` | `10s` | Per-target dial and TLS handshake timeout |
| `--warn-days` | `30` | Mark certificate as `WARN` when expiring within this many days |
| `--fail-days` | `14` | Mark certificate as `FAIL` when expiring within this many days |
| `--strict` | `false` | Exit with code `2` when warnings are present |
| `--json` | `false` | Output results as a formatted JSON array |
| `--csv` | `false` | Output results as RFC 4180 CSV |
| `--quiet` | `false` | Output compact one-line summary (`<host> <status> <days>d <issuer>`) |
| `--version` | `false` | Print version and exit |

Table output highlights statuses with ANSI colors when writing to a terminal and disables colors automatically when `NO_COLOR` is set, `TERM=dumb`, or output is piped.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All targets `OK` (or `WARN` only when `--strict` is not set) |
| `1` | One or more targets failed, expired, had a hostname mismatch, or errored |
| `2` | One or more targets returned `WARN` with `--strict` enabled |

## Related

- [httpprobe](https://github.com/rfc1180/httpprobe) — concurrent HTTP/API latency profiler & CI SLA gate
- [mailcheck](https://github.com/rfc1180/mailcheck) — email deliverability DNS auditor (MX, SPF, DKIM, DMARC, PTR)

## License

MIT — see [LICENSE](LICENSE).
