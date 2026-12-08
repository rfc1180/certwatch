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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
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

type certSpec struct {
	cn         string
	dnsNames   []string
	ips        []net.IP
	notBefore  time.Time
	notAfter   time.Time
	selfSigned bool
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

	var (
		parentCert *x509.Certificate
		parentKey  *ecdsa.PrivateKey
		chain      [][]byte
	)
	if spec.selfSigned || ca == nil {
		parentCert = tmpl
		parentKey = key
	} else {
		parentCert = ca.cert
		parentKey = ca.key
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	chain = append(chain, der)
	if !spec.selfSigned && ca != nil {
		chain = append(chain, ca.cert.Raw)
	}

	tlsCert := tls.Certificate{
		Certificate: chain,
		PrivateKey:  key,
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func serverHostPort(srv *httptest.Server) string {
	return srv.Listener.Addr().String()
}

func TestParseTarget(t *testing.T) {
	tests := []struct {
		raw      string
		wantHost string
		wantPort string
		wantAddr string
		wantErr  bool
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
		if err != nil {
			t.Errorf("ParseTarget(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got.Host != tc.wantHost || got.Port != tc.wantPort || got.Addr != tc.wantAddr {
			t.Errorf("ParseTarget(%q) = %+v, want host=%q port=%q addr=%q",
				tc.raw, got, tc.wantHost, tc.wantPort, tc.wantAddr)
		}
	}
}

func TestInspectValidCertificate(t *testing.T) {
	ca := newTestCA(t, "Internal Test Root CA")
	now := time.Now().UTC()
	srv := newTLSServer(t, ca, certSpec{
		cn:        "app.example.test",
		dnsNames:  []string{"app.example.test", "api.example.test"},
		ips:       []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-24 * time.Hour),
		notAfter:  now.Add(90 * 24 * time.Hour),
	})

	cfg := InspectConfig{
		Timeout:  5 * time.Second,
		WarnDays: 30,
		FailDays: 14,
	}

	res := Inspect(context.Background(), serverHostPort(srv), cfg)
	if res.Status != StatusOK {
		t.Fatalf("expected status OK, got %s (issues=%v, err=%q)", res.Status, res.Issues, res.Error)
	}
	if res.SubjectCN != "app.example.test" {
		t.Errorf("SubjectCN = %q, want %q", res.SubjectCN, "app.example.test")
	}
	if res.Issuer != "Internal Test Root CA" {
		t.Errorf("Issuer = %q, want %q", res.Issuer, "Internal Test Root CA")
	}
	if res.ChainLength != 2 {
		t.Errorf("ChainLength = %d, want 2", res.ChainLength)
	}
	if res.SelfSigned {
		t.Errorf("expected SelfSigned=false")
	}
	if res.Expired {
		t.Errorf("expected Expired=false")
	}
	if res.HostnameMismatch {
		t.Errorf("expected HostnameMismatch=false")
	}
	if res.DaysRemaining < 89 || res.DaysRemaining > 90 {
		t.Errorf("DaysRemaining = %d, want ~89..90", res.DaysRemaining)
	}
	if res.TLSVersion == "" || res.CipherSuite == "" {
		t.Errorf("expected TLSVersion and CipherSuite to be populated, got %q / %q", res.TLSVersion, res.CipherSuite)
	}

	wantSANs := []string{"app.example.test", "api.example.test", "127.0.0.1"}
	if len(res.SANs) != len(wantSANs) {
		t.Fatalf("SANs = %v, want %v", res.SANs, wantSANs)
	}
	for i, s := range wantSANs {
		if res.SANs[i] != s {
			t.Errorf("SANs[%d] = %q, want %q", i, res.SANs[i], s)
		}
	}
}

func TestInspectExpiringSoonAndCritical(t *testing.T) {
	ca := newTestCA(t, "Test CA")
	now := time.Now().UTC()

	warnSrv := newTLSServer(t, ca, certSpec{
		cn:        "warn.example.test",
		ips:       []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-24 * time.Hour),
		notAfter:  now.Add(20*24*time.Hour + 12*time.Hour),
	})
	failSrv := newTLSServer(t, ca, certSpec{
		cn:        "fail.example.test",
		ips:       []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-24 * time.Hour),
		notAfter:  now.Add(7*24*time.Hour + 12*time.Hour),
	})

	cfg := InspectConfig{
		Timeout:  5 * time.Second,
		WarnDays: 30,
		FailDays: 14,
	}

	warnRes := Inspect(context.Background(), serverHostPort(warnSrv), cfg)
	if warnRes.Status != StatusWarn {
		t.Fatalf("expected WARN for 20d cert, got %s (issues=%v)", warnRes.Status, warnRes.Issues)
	}
	if ExitCode([]Result{warnRes}, false) != 0 {
		t.Errorf("expected exit code 0 for WARN without --strict")
	}
	if ExitCode([]Result{warnRes}, true) != 2 {
		t.Errorf("expected exit code 2 for WARN with --strict")
	}

	failRes := Inspect(context.Background(), serverHostPort(failSrv), cfg)
	if failRes.Status != StatusFail {
		t.Fatalf("expected FAIL for 7d cert, got %s (issues=%v)", failRes.Status, failRes.Issues)
	}
	if ExitCode([]Result{failRes}, false) != 1 {
		t.Errorf("expected exit code 1 for FAIL")
	}
}

func TestInspectExpiredCert(t *testing.T) {
	ca := newTestCA(t, "Test CA")
	now := time.Now().UTC()
	srv := newTLSServer(t, ca, certSpec{
		cn:        "expired.example.test",
		ips:       []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-60 * 24 * time.Hour),
		notAfter:  now.Add(-5 * 24 * time.Hour),
	})

	res := Inspect(context.Background(), serverHostPort(srv), InspectConfig{
		Timeout:  5 * time.Second,
		WarnDays: 30,
		FailDays: 14,
	})
	if res.Status != StatusFail {
		t.Fatalf("expected FAIL for expired cert, got %s", res.Status)
	}
	if !res.Expired {
		t.Errorf("expected Expired=true")
	}
	if res.DaysRemaining >= 0 {
		t.Errorf("expected negative DaysRemaining, got %d", res.DaysRemaining)
	}
	if ExitCode([]Result{res}, false) != 1 {
		t.Errorf("expected exit code 1 for expired cert")
	}
}

func TestInspectSelfSignedAndHostnameMismatch(t *testing.T) {
	now := time.Now().UTC()

	// Self-signed cert matching 127.0.0.1 -> WARN (self-signed).
	selfSignedSrv := newTLSServer(t, nil, certSpec{
		cn:         "self.example.test",
		ips:        []net.IP{net.ParseIP("127.0.0.1")},
		notBefore:  now.Add(-24 * time.Hour),
		notAfter:   now.Add(90 * 24 * time.Hour),
		selfSigned: true,
	})

	cfg := InspectConfig{Timeout: 5 * time.Second, WarnDays: 30, FailDays: 14}
	ssRes := Inspect(context.Background(), serverHostPort(selfSignedSrv), cfg)
	if !ssRes.SelfSigned {
		t.Errorf("expected SelfSigned=true")
	}
	if ssRes.Status != StatusWarn {
		t.Errorf("expected StatusWarn for valid-date self-signed cert, got %s", ssRes.Status)
	}

	// Hostname mismatch: cert only valid for other.example.test, connected via 127.0.0.1 -> FAIL.
	ca := newTestCA(t, "Test CA")
	mismatchSrv := newTLSServer(t, ca, certSpec{
		cn:        "other.example.test",
		dnsNames:  []string{"other.example.test"},
		notBefore: now.Add(-24 * time.Hour),
		notAfter:  now.Add(90 * 24 * time.Hour),
	})

	mmRes := Inspect(context.Background(), serverHostPort(mismatchSrv), cfg)
	if !mmRes.HostnameMismatch {
		t.Errorf("expected HostnameMismatch=true")
	}
	if mmRes.Status != StatusFail {
		t.Errorf("expected StatusFail for hostname mismatch, got %s", mmRes.Status)
	}
}

func TestInspectDefaultHttptestTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := Inspect(context.Background(), serverHostPort(srv), InspectConfig{
		Timeout:  5 * time.Second,
		WarnDays: 30,
		FailDays: 14,
	})
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	if res.ChainLength < 1 {
		t.Errorf("expected at least 1 cert in chain, got %d", res.ChainLength)
	}
	if !res.SelfSigned {
		t.Errorf("expected httptest.NewTLSServer default cert to be detected as self-signed")
	}
}

func TestInspectAllConcurrentPreservesOrder(t *testing.T) {
	ca := newTestCA(t, "Batch CA")
	now := time.Now().UTC()

	s1 := newTLSServer(t, ca, certSpec{
		cn: "first.test", ips: []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(100 * 24 * time.Hour),
	})
	s2 := newTLSServer(t, ca, certSpec{
		cn: "second.test", ips: []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(20 * 24 * time.Hour),
	})
	s3 := newTLSServer(t, ca, certSpec{
		cn: "third.test", ips: []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-24 * time.Hour),
	})

	targets := []string{serverHostPort(s1), serverHostPort(s2), serverHostPort(s3)}
	results := InspectAll(context.Background(), targets, InspectConfig{
		Timeout:     5 * time.Second,
		Concurrency: 3,
		WarnDays:    30,
		FailDays:    14,
	})

	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	if results[0].SubjectCN != "first.test" || results[0].Status != StatusOK {
		t.Errorf("results[0] = %+v, want first.test OK", results[0])
	}
	if results[1].SubjectCN != "second.test" || results[1].Status != StatusWarn {
		t.Errorf("results[1] = %+v, want second.test WARN", results[1])
	}
	if results[2].SubjectCN != "third.test" || results[2].Status != StatusFail {
		t.Errorf("results[2] = %+v, want third.test FAIL", results[2])
	}
}

func TestOutputFormatsAndCLI(t *testing.T) {
	ca := newTestCA(t, "CLI Test CA")
	now := time.Now().UTC()
	okSrv := newTLSServer(t, ca, certSpec{
		cn:        "ok.example.test",
		dnsNames:  []string{"ok.example.test", "www.example.test"},
		ips:       []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-24 * time.Hour),
		notAfter:  now.Add(60 * 24 * time.Hour),
	})
	warnSrv := newTLSServer(t, ca, certSpec{
		cn:        "soon.example.test",
		ips:       []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-24 * time.Hour),
		notAfter:  now.Add(20 * 24 * time.Hour),
	})

	// 1. Table output via positional args
	var stdout, stderr bytes.Buffer
	code := run([]string{serverHostPort(okSrv)}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("table run exit code = %d, stderr = %s", code, stderr.String())
	}
	tableOut := stdout.String()
	for _, want := range []string{"STATUS", "TARGET", "✓ OK", "ok.example.test", "CLI Test CA"} {
		if !strings.Contains(tableOut, want) {
			t.Errorf("table output missing %q:\n%s", want, tableOut)
		}
	}

	// 2. JSON output via --file
	tmpDir := t.TempDir()
	targetsFile := filepath.Join(tmpDir, "domains.txt")
	fileContent := "# comment line\n\n" + serverHostPort(okSrv) + "\n" + serverHostPort(warnSrv) + " # inline\n"
	if err := os.WriteFile(targetsFile, []byte(fileContent), 0o600); err != nil {
		t.Fatalf("write targets file: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--json", "--strict", "--file", targetsFile}, nil, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("strict warn run exit code = %d, want 2 (stderr=%s)", code, stderr.String())
	}
	var parsed []Result
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal JSON output: %v\nraw:\n%s", err, stdout.String())
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 JSON results, got %d", len(parsed))
	}
	if parsed[0].Status != StatusOK || parsed[1].Status != StatusWarn {
		t.Errorf("unexpected JSON statuses: %s, %s", parsed[0].Status, parsed[1].Status)
	}

	// 3. CSV output via stdin
	stdout.Reset()
	stderr.Reset()
	stdin := strings.NewReader(serverHostPort(okSrv) + "\n")
	code = run([]string{"--csv"}, stdin, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("csv stdin run exit code = %d, stderr = %s", code, stderr.String())
	}
	records, err := csv.NewReader(&stdout).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV output: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 CSV rows (header + 1 data), got %d", len(records))
	}
	if records[0][0] != "status" || records[1][0] != StatusOK {
		t.Errorf("unexpected CSV content: header=%v row=%v", records[0], records[1])
	}
	if !strings.Contains(records[1][5], "ok.example.test;www.example.test") {
		t.Errorf("expected SANs in CSV column 5, got %q", records[1][5])
	}

	// 4. --version flag
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--version"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("--version exit code = %d, want 0", code)
	}
	if strings.TrimSpace(stdout.String()) != version {
		t.Errorf("--version output = %q, want %q", stdout.String(), version)
	}

	// 5. Conflicting flags --json and --csv
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--json", "--csv", serverHostPort(okSrv)}, nil, &stdout, &stderr); code != 1 {
		t.Fatalf("conflicting flags exit code = %d, want 1", code)
	}
}

func TestConnectionErrorExitCode(t *testing.T) {
	// Bind and immediately close a local TCP listener to get an unused port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	ln.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{"--timeout", "1s", closedAddr}, nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1 on connection error, got %d", code)
	}
	if !strings.Contains(stdout.String(), "✗ ERR") {
		t.Errorf("expected ✗ ERR in table output, got:\n%s", stdout.String())
	}
}
