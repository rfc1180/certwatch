package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	StatusOK    = "OK"
	StatusWarn  = "WARN"
	StatusFail  = "FAIL"
	StatusError = "ERROR"
)

// InspectConfig controls TLS dialing and certificate evaluation thresholds.
type InspectConfig struct {
	Timeout     time.Duration
	Concurrency int
	WarnDays    int
	FailDays    int
	Now         func() time.Time
}

// Target represents a parsed host:port endpoint to inspect.
type Target struct {
	Raw  string
	Host string
	Port string
	Addr string
}

// Result holds the inspection outcome for a single target.
type Result struct {
	Target           string     `json:"target"`
	Host             string     `json:"host"`
	Port             string     `json:"port"`
	Status           string     `json:"status"`
	SubjectCN        string     `json:"subject_cn,omitempty"`
	SANs             []string   `json:"sans,omitempty"`
	Issuer           string     `json:"issuer,omitempty"`
	TLSVersion       string     `json:"tls_version,omitempty"`
	CipherSuite      string     `json:"cipher_suite,omitempty"`
	NotBefore        *time.Time `json:"not_before,omitempty"`
	NotAfter         *time.Time `json:"not_after,omitempty"`
	DaysRemaining    int        `json:"days_remaining"`
	ChainLength      int        `json:"chain_length"`
	SelfSigned       bool       `json:"self_signed"`
	Expired          bool       `json:"expired"`
	HostnameMismatch bool       `json:"hostname_mismatch"`
	Issues           []string   `json:"issues,omitempty"`
	Error            string     `json:"error,omitempty"`
}

// ParseTarget normalizes a domain, host:port, IP:port, or URL into a Target.
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, errors.New("empty target")
	}

	// Strip URL scheme and path if provided (e.g. https://example.com:8443/path).
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid URL %q: %w", raw, err)
		}
		if u.Host == "" {
			return Target{}, fmt.Errorf("missing host in %q", raw)
		}
		s = u.Host
	} else if idx := strings.IndexByte(s, '/'); idx != -1 {
		s = s[:idx]
	}

	var host, port string
	if h, p, err := net.SplitHostPort(s); err == nil {
		host = h
		port = p
	} else {
		// Bare IPv6 address in brackets without port, e.g. [::1]
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			host = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		} else {
			host = s
		}
		port = "443"
	}

	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" {
		return Target{}, fmt.Errorf("missing host in %q", raw)
	}
	if port == "" {
		port = "443"
	}

	return Target{
		Raw:  strings.TrimSpace(raw),
		Host: host,
		Port: port,
		Addr: net.JoinHostPort(host, port),
	}, nil
}

// InspectAll inspects all targets concurrently while preserving input order.
func InspectAll(ctx context.Context, rawTargets []string, cfg InspectConfig) []Result {
	if len(rawTargets) == 0 {
		return nil
	}
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 1
	}
	if concurrency > len(rawTargets) {
		concurrency = len(rawTargets)
	}

	results := make([]Result, len(rawTargets))
	jobs := make(chan int, len(rawTargets))
	for i := range rawTargets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(concurrency)
	for w := 0; w < concurrency; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = Inspect(ctx, rawTargets[idx], cfg)
			}
		}()
	}
	wg.Wait()
	return results
}

// Inspect connects to a single target over TLS and evaluates its leaf certificate.
func Inspect(ctx context.Context, rawTarget string, cfg InspectConfig) Result {
	target, err := ParseTarget(rawTarget)
	if err != nil {
		return Result{
			Target: rawTarget,
			Status: StatusError,
			Error:  err.Error(),
		}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Do not send IP literals in SNI per RFC 6066.
	serverName := target.Host
	if net.ParseIP(target.Host) != nil {
		serverName = ""
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{
			Timeout: timeout,
		},
		Config: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // Always inspect even expired/self-signed/mismatched certs.
			MinVersion:         tls.VersionTLS10,
		},
	}

	conn, err := dialer.DialContext(dialCtx, "tcp", target.Addr)
	if err != nil {
		return Result{
			Target: target.Raw,
			Host:   target.Host,
			Port:   target.Port,
			Status: StatusError,
			Error:  err.Error(),
		}
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return Result{
			Target: target.Raw,
			Host:   target.Host,
			Port:   target.Port,
			Status: StatusError,
			Error:  "unexpected non-TLS connection",
		}
	}

	state := tlsConn.ConnectionState()
	return EvaluateState(target, state, nowFn().UTC(), cfg.WarnDays, cfg.FailDays)
}

// EvaluateState extracts certificate metadata and determines health status.
func EvaluateState(target Target, state tls.ConnectionState, now time.Time, warnDays, failDays int) Result {
	res := Result{
		Target:      target.Raw,
		Host:        target.Host,
		Port:        target.Port,
		TLSVersion:  tlsVersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		ChainLength: len(state.PeerCertificates),
	}

	if len(state.PeerCertificates) == 0 {
		res.Status = StatusError
		res.Error = "server presented no certificates"
		return res
	}

	leaf := state.PeerCertificates[0]
	notBefore := leaf.NotBefore.UTC()
	notAfter := leaf.NotAfter.UTC()

	res.SubjectCN = leaf.Subject.CommonName
	res.SANs = extractSANs(leaf)
	res.Issuer = formatIssuer(leaf)
	res.NotBefore = &notBefore
	res.NotAfter = &notAfter

	remaining := notAfter.Sub(now)
	res.DaysRemaining = int(math.Floor(remaining.Hours() / 24.0))

	if now.After(notAfter) {
		res.Expired = true
	}

	if isSelfSigned(leaf) {
		res.SelfSigned = true
	}

	if err := leaf.VerifyHostname(target.Host); err != nil {
		res.HostnameMismatch = true
	}

	hasFail := false
	hasWarn := false

	if res.Expired {
		hasFail = true
		res.Issues = append(res.Issues, "expired")
	} else if now.Before(notBefore) {
		hasFail = true
		res.Issues = append(res.Issues, "not yet valid")
	} else if res.DaysRemaining <= failDays {
		hasFail = true
		res.Issues = append(res.Issues, fmt.Sprintf("expires in %dd (<= %dd)", res.DaysRemaining, failDays))
	} else if res.DaysRemaining <= warnDays {
		hasWarn = true
		res.Issues = append(res.Issues, fmt.Sprintf("expires in %dd (<= %dd)", res.DaysRemaining, warnDays))
	}

	if res.HostnameMismatch {
		hasFail = true
		res.Issues = append(res.Issues, "hostname mismatch")
	}

	if res.SelfSigned {
		hasWarn = true
		res.Issues = append(res.Issues, "self-signed")
	}

	switch {
	case hasFail:
		res.Status = StatusFail
	case hasWarn:
		res.Status = StatusWarn
	default:
		res.Status = StatusOK
	}

	return res
}

func extractSANs(cert *x509.Certificate) []string {
	sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	return sans
}

func formatIssuer(cert *x509.Certificate) string {
	if cert.Issuer.CommonName != "" {
		return cert.Issuer.CommonName
	}
	if len(cert.Issuer.Organization) > 0 && cert.Issuer.Organization[0] != "" {
		return cert.Issuer.Organization[0]
	}
	return cert.Issuer.String()
}

func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		if v == 0 {
			return ""
		}
		return fmt.Sprintf("0x%04x", v)
	}
}
