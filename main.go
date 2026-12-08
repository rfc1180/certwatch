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

var version = "v0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("certwatch", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		filePath    string
		concurrency int
		timeout     time.Duration
		warnDays    int
		failDays    int
		strict      bool
		jsonOut     bool
		csvOut      bool
		showVersion bool
	)

	fs.StringVar(&filePath, "file", "", "read targets from file (one per line, '-' for stdin)")
	fs.IntVar(&concurrency, "concurrency", 10, "maximum concurrent TLS connections")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "per-target dial and handshake timeout")
	fs.IntVar(&warnDays, "warn-days", 30, "warn when certificate expires within this many days")
	fs.IntVar(&failDays, "fail-days", 14, "fail when certificate expires within this many days")
	fs.BoolVar(&strict, "strict", false, "exit with code 2 when warnings are present")
	fs.BoolVar(&jsonOut, "json", false, "output results as JSON")
	fs.BoolVar(&csvOut, "csv", false, "output results as CSV")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: certwatch [flags] [host[:port] ...]\n\n")
		fmt.Fprintf(stderr, "Audit TLS/SSL certificates, chains, and expiry dates concurrently.\n\n")
		fmt.Fprintf(stderr, "Flags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExit codes:\n")
		fmt.Fprintf(stderr, "  0  All targets OK (or warnings only without --strict)\n")
		fmt.Fprintf(stderr, "  1  One or more targets failed, expired, or errored\n")
		fmt.Fprintf(stderr, "  2  One or more targets warned with --strict enabled\n")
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

	if jsonOut && csvOut {
		fmt.Fprintln(stderr, "error: --json and --csv cannot be used together")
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

	cfg := InspectConfig{
		Timeout:     timeout,
		Concurrency: concurrency,
		WarnDays:    warnDays,
		FailDays:    failDays,
	}

	results := InspectAll(context.Background(), targets, cfg)

	var writeErr error
	switch {
	case jsonOut:
		writeErr = WriteJSON(stdout, results)
	case csvOut:
		writeErr = WriteCSV(stdout, results)
	default:
		writeErr = WriteTable(stdout, results)
	}
	if writeErr != nil {
		fmt.Fprintf(stderr, "error writing output: %v\n", writeErr)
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

	if filePath != "" {
		var r io.Reader
		if filePath == "-" {
			r = stdin
		} else {
			f, err := os.Open(filePath)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", filePath, err)
			}
			defer f.Close()
			r = f
		}
		fromFile, err := readTargets(r)
		if err != nil {
			return nil, err
		}
		targets = append(targets, fromFile...)
	} else if len(targets) == 0 && stdin != nil && !isTerminal(stdin) {
		fromStdin, err := readTargets(stdin)
		if err != nil {
			return nil, err
		}
		targets = append(targets, fromStdin...)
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
		// Allow inline comments separated by whitespace.
		if fields := strings.Fields(line); len(fields) > 0 {
			targets = append(targets, fields[0])
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}

func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}
