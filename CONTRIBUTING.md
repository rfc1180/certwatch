# Contributing to certwatch

Thanks for your interest in contributing to `certwatch`!

## Guiding Principles

- **Zero external dependencies**: Keep `go.mod` free of third-party dependencies — everything should rely solely on the Go standard library.
- **Clean, idiomatic Go**: Prefer small, readable functions and preserve input ordering and deterministic exit codes.
- **Tests included**: New flags, output formats, or certificate checks should come with local unit/CLI tests (no live internet required in `go test`).

## Development Setup

Requirements: Go 1.22 or newer.

```sh
git clone https://github.com/rfc1180/certwatch.git
cd certwatch
go vet ./...
go test -v -race ./...
go build -o certwatch .
```

## Submitting Changes

1. Fork the repository and create a topic branch from `main`.
2. Make focused, atomic commits with clear messages (for example, `feat: ...`, `fix: ...`, `test: ...`, `docs: ...`).
3. Ensure `go vet ./...` and `go test -v -race ./...` pass with zero warnings.
4. Open a pull request describing the motivation, behavior change, and how it was tested.

## Reporting Issues

Use the GitHub issue templates for bug reports and feature requests, and include `certwatch --version`, OS/Go version, and minimal reproduction steps where possible.
