package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

var version = "v0.2.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("certwatch", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		filePath    string
		cfg         InspectConfig
		strict      bool
		jsonOut     bool
		csvOut      bool
		quiet       bool
		showVersion bool
	)

	fs.StringVar(&filePath, "file", "", "read targets from file (one per line, '-' for stdin)")
	fs.IntVar(&cfg.Concurrency, "concurrency", 10, "maximum concurrent TLS connections")
	fs.DurationVar(&cfg.Timeout, "timeout", 10*time.Second, "per-target dial and handshake timeout")
	fs.IntVar(&cfg.WarnDays, "warn-days", 30, "warn when certificate expires within this many days")
	fs.IntVar(&cfg.FailDays, "fail-days", 14, "fail when certificate expires within this many days")
	fs.BoolVar(&strict, "strict", false, "exit with code 2 when warnings are present")
	fs.BoolVar(&jsonOut, "json", false, "output results as JSON")
	fs.BoolVar(&csvOut, "csv", false, "output results as CSV")
	fs.BoolVar(&quiet, "quiet", false, "output compact one-line summary per target")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")

	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: certwatch [flags] [host[:port] ...]\n\nAudit TLS/SSL certificates, chains, and expiry dates concurrently.\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprint(stderr, "\nExit codes:\n  0  All targets OK (or warnings only without --strict)\n  1  One or more targets failed, expired, or errored\n  2  One or more targets warned with --strict enabled\n")
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}
	formats := 0
	if jsonOut {
		formats++
	}
	if csvOut {
		formats++
	}
	if quiet {
		formats++
	}
	if formats > 1 {
		fmt.Fprintln(stderr, "error: --json, --csv, and --quiet cannot be used together")
		return 1
	}

	targets, err := collectTargets(fs.Args(), filePath, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if len(targets) == 0 {
		fs.Usage()
		return 1
	}

	results := InspectAll(context.Background(), targets, cfg)

	write := WriteTable
	switch {
	case jsonOut:
		write = WriteJSON
	case csvOut:
		write = WriteCSV
	case quiet:
		write = WriteQuiet
	}
	if err := write(stdout, results); err != nil {
		fmt.Fprintf(stderr, "error writing output: %v\n", err)
		return 1
	}

	return ExitCode(results, strict)
}

func collectTargets(positional []string, filePath string, stdin io.Reader) ([]string, error) {
	var targets []string
	for _, arg := range positional {
		if s := strings.TrimSpace(arg); s != "" {
			targets = append(targets, s)
		}
	}

	var extra io.Reader
	switch {
	case filePath == "-":
		extra = stdin
	case filePath != "":
		f, err := os.Open(filePath)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", filePath, err)
		}
		defer f.Close()
		extra = f
	case len(targets) == 0 && stdin != nil && !isTerminal(stdin):
		extra = stdin
	}

	if extra != nil {
		fromReader, err := readTargets(extra)
		if err != nil {
			return nil, err
		}
		targets = append(targets, fromReader...)
	}
	return targets, nil
}

func readTargets(r io.Reader) ([]string, error) {
	var targets []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if fields := strings.Fields(line); len(fields) > 0 {
			targets = append(targets, fields[0])
		}
	}
	return targets, scanner.Err()
}

func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && (info.Mode()&os.ModeCharDevice) != 0
}
