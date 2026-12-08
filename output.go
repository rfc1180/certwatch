package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// ExitCode determines the process exit code from inspection results.
// 0 = all OK (or warnings only without --strict)
// 1 = fail, expired, or connection error
// 2 = warning present with --strict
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
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "STATUS\tTARGET\tSUBJECT\tISSUER\tTLS\tEXPIRES\tDAYS\tCHAIN\tNOTES"); err != nil {
		return err
	}

	for _, r := range results {
		status := statusLabel(r.Status)
		if r.Status == StatusError {
			if _, err := fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\t-\t-\t0\t%s\n",
				status, r.Target, r.Error); err != nil {
				return err
			}
			continue
		}

		subject := r.SubjectCN
		if subject == "" && len(r.SANs) > 0 {
			subject = r.SANs[0]
		}
		if subject == "" {
			subject = "-"
		}

		issuer := r.Issuer
		if issuer == "" {
			issuer = "-"
		}

		expires := "-"
		if r.NotAfter != nil {
			expires = r.NotAfter.Format("2006-01-02")
		}

		notes := "-"
		if len(r.Issues) > 0 {
			notes = strings.Join(r.Issues, ", ")
		}

		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
			status,
			r.Target,
			truncate(subject, 32),
			truncate(issuer, 28),
			r.TLSVersion,
			expires,
			r.DaysRemaining,
			r.ChainLength,
			notes,
		); err != nil {
			return err
		}
	}

	return tw.Flush()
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
		"status",
		"target",
		"host",
		"port",
		"subject_cn",
		"sans",
		"issuer",
		"tls_version",
		"cipher_suite",
		"not_before",
		"not_after",
		"days_remaining",
		"chain_length",
		"self_signed",
		"expired",
		"hostname_mismatch",
		"issues",
		"error",
	}
	if err := cw.Write(header); err != nil {
		return err
	}

	for _, r := range results {
		notBefore := ""
		if r.NotBefore != nil {
			notBefore = r.NotBefore.Format(time.RFC3339)
		}
		notAfter := ""
		if r.NotAfter != nil {
			notAfter = r.NotAfter.Format(time.RFC3339)
		}

		row := []string{
			r.Status,
			r.Target,
			r.Host,
			r.Port,
			r.SubjectCN,
			strings.Join(r.SANs, ";"),
			r.Issuer,
			r.TLSVersion,
			r.CipherSuite,
			notBefore,
			notAfter,
			strconv.Itoa(r.DaysRemaining),
			strconv.Itoa(r.ChainLength),
			strconv.FormatBool(r.SelfSigned),
			strconv.FormatBool(r.Expired),
			strconv.FormatBool(r.HostnameMismatch),
			strings.Join(r.Issues, "; "),
			r.Error,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}

	cw.Flush()
	return cw.Error()
}

func statusLabel(status string) string {
	switch status {
	case StatusOK:
		return "✓ OK"
	case StatusWarn:
		return "⚠ WARN"
	case StatusFail:
		return "✗ FAIL"
	case StatusError:
		return "✗ ERR"
	default:
		return status
	}
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}
