package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
)

var statusLabels = map[string]string{
	StatusOK:    "✓ OK",
	StatusWarn:  "⚠ WARN",
	StatusFail:  "✗ FAIL",
	StatusError: "✗ ERR",
}

var statusColors = map[string]string{
	StatusOK:    ansiGreen,
	StatusWarn:  ansiYellow,
	StatusFail:  ansiRed,
	StatusError: ansiRed,
}

// ColorEnabled reports whether ANSI color output should be used for w.
// Color is disabled when NO_COLOR is set to a non-empty value, TERM is "dumb",
// or w is not an interactive terminal.
func ColorEnabled(w io.Writer) bool {
	return colorEnabled(isTerminalWriter(w))
}

func colorEnabled(isTTY bool) bool {
	if !isTTY {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	return true
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && (info.Mode()&os.ModeCharDevice) != 0
}

// ExitCode returns 0 (OK / WARN without --strict), 1 (FAIL or ERROR), or 2 (WARN with --strict).
func ExitCode(results []Result, strict bool) int {
	hasWarn := false
	for _, r := range results {
		switch r.Status {
		case StatusFail, StatusError:
			return 1
		case StatusWarn:
			hasWarn = true
		}
	}
	if strict && hasWarn {
		return 2
	}
	return 0
}

// WriteTable writes results as an aligned human-readable terminal table.
func WriteTable(w io.Writer, results []Result) error {
	return writeTable(w, results, ColorEnabled(w))
}

func writeTable(w io.Writer, results []Result, useColor bool) error {
	var buf bytes.Buffer
	dst := w
	if useColor {
		dst = &buf
	}

	tw := tabwriter.NewWriter(dst, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "STATUS\tTARGET\tSUBJECT\tISSUER\tTLS\tEXPIRES\tDAYS\tCHAIN\tNOTES"); err != nil {
		return err
	}

	for _, r := range results {
		label := statusLabels[r.Status]
		if label == "" {
			label = r.Status
		}
		var err error
		if r.Status == StatusError {
			_, err = fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\t-\t-\t0\t%s\n", label, r.Target, r.Error)
		} else {
			subject := r.SubjectCN
			if subject == "" && len(r.SANs) > 0 {
				subject = r.SANs[0]
			}
			_, err = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
				label, r.Target, truncate(orDash(subject), 32), truncate(orDash(r.Issuer), 28),
				orDash(r.TLSVersion), orDash(fmtTime(r.NotAfter, "2006-01-02")),
				r.DaysRemaining, r.ChainLength, orDash(strings.Join(r.Issues, ", ")),
			)
		}
		if err != nil {
			return err
		}
	}

	if err := tw.Flush(); err != nil {
		return err
	}
	if !useColor {
		return nil
	}
	_, err := io.WriteString(w, colorizeTable(buf.String()))
	return err
}

func colorizeTable(plain string) string {
	var b strings.Builder
	b.Grow(len(plain) + 64)
	for i, line := range strings.SplitAfter(plain, "\n") {
		if i > 0 {
			for status, label := range statusLabels {
				if strings.HasPrefix(line, label) {
					if color := statusColors[status]; color != "" {
						line = color + label + ansiReset + line[len(label):]
					}
					break
				}
			}
		}
		b.WriteString(line)
	}
	return b.String()
}

// WriteQuiet writes a compact one-line summary per target for scripts and cron jobs:
// "<host> <status> <days>d <issuer>" (or "<host> ERROR - <error>" on connection errors).
func WriteQuiet(w io.Writer, results []Result) error {
	for _, r := range results {
		host := r.Target
		if host == "" {
			host = r.Host
		}
		var err error
		if r.Status == StatusError {
			_, err = fmt.Fprintf(w, "%s %s - %s\n", host, r.Status, orDash(r.Error))
		} else {
			_, err = fmt.Fprintf(w, "%s %s %dd %s\n", host, r.Status, r.DaysRemaining, orDash(r.Issuer))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// WriteJSON writes results as a formatted JSON array.
func WriteJSON(w io.Writer, results []Result) error {
	if results == nil {
		results = []Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}

// WriteCSV writes results as RFC 4180 CSV with a header row.
func WriteCSV(w io.Writer, results []Result) error {
	cw := csv.NewWriter(w)
	header := []string{
		"status", "target", "host", "port", "subject_cn", "sans", "issuer",
		"tls_version", "cipher_suite", "not_before", "not_after", "days_remaining",
		"chain_length", "self_signed", "expired", "hostname_mismatch", "issues", "error",
	}
	if err := cw.Write(header); err != nil {
		return err
	}

	for _, r := range results {
		row := []string{
			r.Status, r.Target, r.Host, r.Port, r.SubjectCN, strings.Join(r.SANs, ";"), r.Issuer,
			r.TLSVersion, r.CipherSuite, fmtTime(r.NotBefore, time.RFC3339), fmtTime(r.NotAfter, time.RFC3339),
			strconv.Itoa(r.DaysRemaining), strconv.Itoa(r.ChainLength),
			strconv.FormatBool(r.SelfSigned), strconv.FormatBool(r.Expired), strconv.FormatBool(r.HostnameMismatch),
			strings.Join(r.Issues, "; "), r.Error,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}

	cw.Flush()
	return cw.Error()
}

func fmtTime(t *time.Time, layout string) string {
	if t == nil {
		return ""
	}
	return t.Format(layout)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func truncate(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-1]) + "…"
}
