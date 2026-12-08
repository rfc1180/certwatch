package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	loopbackIP = net.ParseIP("127.0.0.1")
	defaultCfg = InspectConfig{Timeout: 5 * time.Second, WarnDays: 30, FailDays: 14}
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

type certSpec struct {
	cn         string
	dnsNames   []string
	ips        []net.IP
	notBefore  time.Time
	notAfter   time.Time
	selfSigned bool
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test Authority"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return &testCA{cert: cert, key: key}
}

func newTLSServer(t *testing.T, ca *testCA, spec certSpec) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: spec.cn},
		DNSNames:     spec.dnsNames,
		IPAddresses:  spec.ips,
		NotBefore:    spec.notBefore,
		NotAfter:     spec.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	parentCert, parentKey := tmpl, key
	if !spec.selfSigned && ca != nil {
		parentCert, parentKey = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	chain := [][]byte{der}
	if !spec.selfSigned && ca != nil {
		chain = append(chain, ca.cert.Raw)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestParseTarget(t *testing.T) {
	tests := []struct {
		raw, host, port, addr string
		wantErr               bool
	}{
		{"example.com", "example.com", "443", "example.com:443", false},
		{"api.example.com:8443", "api.example.com", "8443", "api.example.com:8443", false},
		{"https://secure.example.com/health", "secure.example.com", "443", "secure.example.com:443", false},
		{"https://secure.example.com:9443/v1", "secure.example.com", "9443", "secure.example.com:9443", false},
		{"127.0.0.1:8443", "127.0.0.1", "8443", "127.0.0.1:8443", false},
		{"[::1]:8443", "::1", "8443", "[::1]:8443", false},
		{"[::1]", "::1", "443", "[::1]:443", false},
		{"   ", "", "", "", true},
		{"https://", "", "", "", true},
	}

	for _, tc := range tests {
		got, err := ParseTarget(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseTarget(%q) expected error, got %+v", tc.raw, got)
			}
			continue
		}
		if err != nil || got.Host != tc.host || got.Port != tc.port || got.Addr != tc.addr {
			t.Errorf("ParseTarget(%q) = (%+v, %v), want %s/%s/%s", tc.raw, got, err, tc.host, tc.port, tc.addr)
		}
	}
}

func TestInspectValidCertificate(t *testing.T) {
	ca := newTestCA(t, "Internal Test Root CA")
	now := time.Now().UTC()
	srv := newTLSServer(t, ca, certSpec{
		cn: "app.example.test", dnsNames: []string{"app.example.test", "api.example.test"},
		ips: []net.IP{loopbackIP}, notBefore: now.Add(-24 * time.Hour), notAfter: now.Add(90 * 24 * time.Hour),
	})

	res := Inspect(context.Background(), srv.Listener.Addr().String(), defaultCfg)
	if res.Status != StatusOK {
		t.Fatalf("status = %s, want OK (issues=%v, err=%q)", res.Status, res.Issues, res.Error)
	}
	if res.SubjectCN != "app.example.test" || res.Issuer != "Internal Test Root CA" || res.ChainLength != 2 {
		t.Errorf("metadata mismatch: cn=%q issuer=%q chain=%d", res.SubjectCN, res.Issuer, res.ChainLength)
	}
	if res.SelfSigned || res.Expired || res.HostnameMismatch || res.DaysRemaining < 89 || res.DaysRemaining > 90 {
		t.Errorf("unexpected flags/days: selfSigned=%v expired=%v mismatch=%v days=%d", res.SelfSigned, res.Expired, res.HostnameMismatch, res.DaysRemaining)
	}
	if res.TLSVersion == "" || res.CipherSuite == "" {
		t.Errorf("missing TLS metadata: version=%q cipher=%q", res.TLSVersion, res.CipherSuite)
	}
	if want := []string{"app.example.test", "api.example.test", "127.0.0.1"}; !slices.Equal(res.SANs, want) {
		t.Errorf("SANs = %v, want %v", res.SANs, want)
	}
}

func TestInspectCertificateStates(t *testing.T) {
	ca := newTestCA(t, "Test CA")
	now, day := time.Now().UTC(), 24*time.Hour

	cases := []struct {
		name       string
		ca         *testCA
		spec       certSpec
		wantStatus string
		wantExit   int
		strictExit int
		check      func(*testing.T, Result)
	}{
		{"warn-expiring", ca, certSpec{cn: "warn.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-day), notAfter: now.Add(20*day + 12*time.Hour)}, StatusWarn, 0, 2, nil},
		{"fail-expiring", ca, certSpec{cn: "fail.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-day), notAfter: now.Add(7*day + 12*time.Hour)}, StatusFail, 1, 1, nil},
		{"expired", ca, certSpec{cn: "expired.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-60 * day), notAfter: now.Add(-5 * day)}, StatusFail, 1, 1, func(t *testing.T, r Result) {
			if !r.Expired || r.DaysRemaining >= 0 {
				t.Errorf("expired=%v days=%d, want true and <0", r.Expired, r.DaysRemaining)
			}
		}},
		{"not-yet-valid", ca, certSpec{cn: "future.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(2 * day), notAfter: now.Add(90 * day)}, StatusFail, 1, 1, nil},
		{"self-signed", nil, certSpec{cn: "self.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-day), notAfter: now.Add(90 * day), selfSigned: true}, StatusWarn, 0, 2, func(t *testing.T, r Result) {
			if !r.SelfSigned {
				t.Errorf("expected SelfSigned=true")
			}
		}},
		{"hostname-mismatch", ca, certSpec{cn: "other.test", dnsNames: []string{"other.test"}, notBefore: now.Add(-day), notAfter: now.Add(90 * day)}, StatusFail, 1, 1, func(t *testing.T, r Result) {
			if !r.HostnameMismatch {
				t.Errorf("expected HostnameMismatch=true")
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTLSServer(t, tc.ca, tc.spec)
			res := Inspect(context.Background(), srv.Listener.Addr().String(), defaultCfg)
			if res.Status != tc.wantStatus {
				t.Fatalf("status = %s, want %s (issues=%v)", res.Status, tc.wantStatus, res.Issues)
			}
			if got := ExitCode([]Result{res}, false); got != tc.wantExit {
				t.Errorf("ExitCode(strict=false) = %d, want %d", got, tc.wantExit)
			}
			if got := ExitCode([]Result{res}, true); got != tc.strictExit {
				t.Errorf("ExitCode(strict=true) = %d, want %d", got, tc.strictExit)
			}
			if tc.check != nil {
				tc.check(t, res)
			}
		})
	}
}

func TestInspectDefaultHttptestTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()

	res := Inspect(context.Background(), srv.Listener.Addr().String(), defaultCfg)
	if res.Error != "" || res.ChainLength < 1 || !res.SelfSigned {
		t.Errorf("unexpected result: err=%q chain=%d selfSigned=%v", res.Error, res.ChainLength, res.SelfSigned)
	}
}

func TestInspectAllConcurrentPreservesOrder(t *testing.T) {
	ca := newTestCA(t, "Batch CA")
	now, day := time.Now().UTC(), 24*time.Hour

	s1 := newTLSServer(t, ca, certSpec{cn: "first.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-time.Hour), notAfter: now.Add(100 * day)})
	s2 := newTLSServer(t, ca, certSpec{cn: "second.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-time.Hour), notAfter: now.Add(20 * day)})
	s3 := newTLSServer(t, ca, certSpec{cn: "third.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-2 * day), notAfter: now.Add(-day)})

	cfg := defaultCfg
	cfg.Concurrency = 3
	results := InspectAll(context.Background(), []string{s1.Listener.Addr().String(), s2.Listener.Addr().String(), s3.Listener.Addr().String()}, cfg)

	want := []struct{ cn, status string }{{"first.test", StatusOK}, {"second.test", StatusWarn}, {"third.test", StatusFail}}
	if len(results) != len(want) {
		t.Fatalf("got %d results, want %d", len(results), len(want))
	}
	for i, w := range want {
		if results[i].SubjectCN != w.cn || results[i].Status != w.status {
			t.Errorf("results[%d] = (%s, %s), want (%s, %s)", i, results[i].SubjectCN, results[i].Status, w.cn, w.status)
		}
	}
}

func TestOutputFormatsAndCLI(t *testing.T) {
	ca := newTestCA(t, "CLI Test CA")
	now, day := time.Now().UTC(), 24*time.Hour
	okSrv := newTLSServer(t, ca, certSpec{
		cn: "ok.example.test", dnsNames: []string{"ok.example.test", "www.example.test"},
		ips: []net.IP{loopbackIP}, notBefore: now.Add(-day), notAfter: now.Add(60 * day),
	})
	warnSrv := newTLSServer(t, ca, certSpec{
		cn: "soon.example.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-day), notAfter: now.Add(20 * day),
	})

	runCLI := func(args []string, stdin io.Reader) (int, string, string) {
		var out, errBuf bytes.Buffer
		return run(args, stdin, &out, &errBuf), out.String(), errBuf.String()
	}

	// Table output via positional args
	code, out, errOut := runCLI([]string{okSrv.Listener.Addr().String()}, nil)
	if code != 0 {
		t.Fatalf("table exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"STATUS", "TARGET", "✓ OK", "ok.example.test", "CLI Test CA"} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}

	// JSON output via --file with --strict
	targetsFile := filepath.Join(t.TempDir(), "domains.txt")
	content := "# comment\n\n" + okSrv.Listener.Addr().String() + "\n" + warnSrv.Listener.Addr().String() + " # inline\n"
	if err := os.WriteFile(targetsFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write targets file: %v", err)
	}
	code, out, errOut = runCLI([]string{"--json", "--strict", "--file", targetsFile}, nil)
	if code != 2 {
		t.Fatalf("strict warn exit=%d, want 2 (stderr=%s)", code, errOut)
	}
	var parsed []Result
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("unmarshal JSON: %v\n%s", err, out)
	}
	if len(parsed) != 2 || parsed[0].Status != StatusOK || parsed[1].Status != StatusWarn {
		t.Errorf("unexpected JSON results: %+v", parsed)
	}

	// CSV output via stdin
	code, out, errOut = runCLI([]string{"--csv"}, strings.NewReader(okSrv.Listener.Addr().String()+"\n"))
	if code != 0 {
		t.Fatalf("csv exit=%d stderr=%s", code, errOut)
	}
	records, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(records) != 2 || records[0][0] != "status" || records[1][0] != StatusOK || !strings.Contains(records[1][5], "ok.example.test;www.example.test") {
		t.Errorf("unexpected CSV: %v", records)
	}

	// --version, --help, and conflicting flags
	if code, out, _ = runCLI([]string{"--version"}, nil); code != 0 || strings.TrimSpace(out) != version {
		t.Errorf("--version: code=%d out=%q", code, out)
	}
	if code, _, errOut = runCLI([]string{"--help"}, nil); code != 0 || !strings.Contains(errOut, "Usage: certwatch") {
		t.Errorf("--help: code=%d stderr=%q", code, errOut)
	}
	if code, _, _ = runCLI([]string{"--json", "--csv", okSrv.Listener.Addr().String()}, nil); code != 1 {
		t.Errorf("conflicting flags exit=%d, want 1", code)
	}
}

func TestConnectionErrorExitCode(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	ln.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--timeout", "1s", closedAddr}, nil, &stdout, &stderr); code != 1 {
		t.Fatalf("exit=%d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "✗ ERR") {
		t.Errorf("expected ✗ ERR in output:\n%s", stdout.String())
	}
}

func TestWriteQuiet(t *testing.T) {
	results := []Result{
		{Target: "example.com", Host: "example.com", Status: StatusOK, DaysRemaining: 88, Issuer: "R11"},
		{Target: "staging.example.com:8443", Host: "staging.example.com", Status: StatusWarn, DaysRemaining: 20, Issuer: "E5"},
		{Target: "legacy.example.com", Host: "legacy.example.com", Status: StatusFail, DaysRemaining: -6, Issuer: "ZeroSSL RSA"},
		{Target: "", Host: "fallback.example.com", Status: StatusOK, DaysRemaining: 45, Issuer: ""},
		{Target: "down.example.com", Host: "down.example.com", Status: StatusError, Error: "connection refused"},
	}

	var buf bytes.Buffer
	if err := WriteQuiet(&buf, results); err != nil {
		t.Fatalf("WriteQuiet error: %v", err)
	}

	want := strings.Join([]string{
		"example.com OK 88d R11",
		"staging.example.com:8443 WARN 20d E5",
		"legacy.example.com FAIL -6d ZeroSSL RSA",
		"fallback.example.com OK 45d -",
		"down.example.com ERROR - connection refused",
	}, "\n") + "\n"

	if got := buf.String(); got != want {
		t.Errorf("WriteQuiet output mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Errorf("WriteQuiet should not contain ANSI escape codes: %q", buf.String())
	}
}

func TestQuietCLIMode(t *testing.T) {
	ca := newTestCA(t, "Quiet Test CA")
	now, day := time.Now().UTC(), 24*time.Hour
	okSrv := newTLSServer(t, ca, certSpec{
		cn: "ok.quiet.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-day), notAfter: now.Add(60 * day),
	})
	warnSrv := newTLSServer(t, ca, certSpec{
		cn: "warn.quiet.test", ips: []net.IP{loopbackIP}, notBefore: now.Add(-day), notAfter: now.Add(20 * day),
	})

	runCLI := func(args []string) (int, string, string) {
		var out, errBuf bytes.Buffer
		return run(args, nil, &out, &errBuf), out.String(), errBuf.String()
	}

	okAddr := okSrv.Listener.Addr().String()
	warnAddr := warnSrv.Listener.Addr().String()

	code, out, errOut := runCLI([]string{"--quiet", okAddr, warnAddr})
	if code != 0 {
		t.Fatalf("--quiet exit=%d, want 0 (stderr=%s)", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("--quiet got %d lines, want 2:\n%s", len(lines), out)
	}
	if !strings.HasPrefix(lines[0], okAddr+" OK ") || !strings.HasSuffix(lines[0], "d Quiet Test CA") {
		t.Errorf("unexpected OK quiet line: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], warnAddr+" WARN ") || !strings.HasSuffix(lines[1], "d Quiet Test CA") {
		t.Errorf("unexpected WARN quiet line: %q", lines[1])
	}

	// --quiet with --strict exits 2 on warning
	if code, _, errOut = runCLI([]string{"--quiet", "--strict", warnAddr}); code != 2 {
		t.Errorf("--quiet --strict exit=%d, want 2 (stderr=%s)", code, errOut)
	}

	// --quiet conflicts with --json and --csv
	for _, pair := range [][]string{{"--quiet", "--json", okAddr}, {"--quiet", "--csv", okAddr}} {
		if code, _, _ = runCLI(pair); code != 1 {
			t.Errorf("conflicting flags %v exit=%d, want 1", pair, code)
		}
	}
}

func TestNoColorAndTableColor(t *testing.T) {
	cases := []struct {
		name    string
		isTTY   bool
		noColor string
		term    string
		want    bool
	}{
		{"tty-default", true, "", "xterm-256color", true},
		{"tty-no-color-1", true, "1", "xterm-256color", false},
		{"tty-no-color-0", true, "0", "xterm-256color", false},
		{"tty-dumb-term", true, "", "dumb", false},
		{"non-tty", false, "", "xterm-256color", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NO_COLOR", tc.noColor)
			t.Setenv("TERM", tc.term)
			if got := colorEnabled(tc.isTTY); got != tc.want {
				t.Errorf("colorEnabled(%v) with NO_COLOR=%q TERM=%q = %v, want %v",
					tc.isTTY, tc.noColor, tc.term, got, tc.want)
			}
		})
	}

	if ColorEnabled(&bytes.Buffer{}) {
		t.Errorf("ColorEnabled(bytes.Buffer) = true, want false")
	}

	now := time.Date(2026, 9, 14, 0, 0, 0, 0, time.UTC)
	results := []Result{
		{Target: "ok.test", Status: StatusOK, SubjectCN: "ok.test", Issuer: "R11", TLSVersion: "TLS 1.3", NotAfter: &now, DaysRemaining: 88, ChainLength: 2},
		{Target: "warn.test", Status: StatusWarn, SubjectCN: "warn.test", Issuer: "R11", TLSVersion: "TLS 1.3", NotAfter: &now, DaysRemaining: 20, ChainLength: 2, Issues: []string{"expires in 20d (<= 30d)"}},
		{Target: "fail.test", Status: StatusFail, SubjectCN: "fail.test", Issuer: "R11", TLSVersion: "TLS 1.2", NotAfter: &now, DaysRemaining: -3, ChainLength: 2, Issues: []string{"expired"}},
		{Target: "err.test", Status: StatusError, Error: "connection refused"},
	}

	var plainBuf, colorBuf bytes.Buffer
	if err := writeTable(&plainBuf, results, false); err != nil {
		t.Fatalf("writeTable(plain) error: %v", err)
	}
	if err := writeTable(&colorBuf, results, true); err != nil {
		t.Fatalf("writeTable(color) error: %v", err)
	}

	if strings.Contains(plainBuf.String(), "\x1b[") {
		t.Errorf("plain table should not contain ANSI escapes:\n%s", plainBuf.String())
	}

	colored := colorBuf.String()
	for _, want := range []string{
		ansiGreen + "✓ OK" + ansiReset,
		ansiYellow + "⚠ WARN" + ansiReset,
		ansiRed + "✗ FAIL" + ansiReset,
		ansiRed + "✗ ERR" + ansiReset,
	} {
		if !strings.Contains(colored, want) {
			t.Errorf("colored table missing %q:\n%s", want, colored)
		}
	}

	// Stripping ANSI codes from colored table must match plain table byte-for-byte (preserves alignment).
	stripped := colored
	for _, seq := range []string{ansiGreen, ansiYellow, ansiRed, ansiReset} {
		stripped = strings.ReplaceAll(stripped, seq, "")
	}
	if stripped != plainBuf.String() {
		t.Errorf("colored table alignment drifted from plain table:\nstripped:\n%s\nplain:\n%s", stripped, plainBuf.String())
	}

	// End-to-end NO_COLOR check through WriteTable
	t.Setenv("NO_COLOR", "1")
	var noColorBuf bytes.Buffer
	if err := WriteTable(&noColorBuf, results); err != nil {
		t.Fatalf("WriteTable with NO_COLOR error: %v", err)
	}
	if strings.Contains(noColorBuf.String(), "\x1b[") {
		t.Errorf("WriteTable with NO_COLOR=1 emitted ANSI escapes:\n%s", noColorBuf.String())
	}
}
