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
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, errors.New("empty target")
	}

	s := raw
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid URL %q: %w", raw, err)
		}
		if u.Host == "" {
			return Target{}, fmt.Errorf("missing host in %q", raw)
		}
		s = u.Host
	} else {
		s, _, _ = strings.Cut(s, "/")
	}

	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = s
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			host = s[1 : len(s)-1]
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

	return Target{Raw: raw, Host: host, Port: port, Addr: net.JoinHostPort(host, port)}, nil
}

// InspectAll inspects all targets concurrently while preserving input order.
func InspectAll(ctx context.Context, rawTargets []string, cfg InspectConfig) []Result {
	if len(rawTargets) == 0 {
		return nil
	}

	sem := make(chan struct{}, min(max(cfg.Concurrency, 1), len(rawTargets)))
	results := make([]Result, len(rawTargets))
	var wg sync.WaitGroup
	for i, raw := range rawTargets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			results[i] = Inspect(ctx, raw, cfg)
		}()
	}
	wg.Wait()
	return results
}

// Inspect connects to a single target over TLS and evaluates its leaf certificate.
func Inspect(ctx context.Context, rawTarget string, cfg InspectConfig) Result {
	target, err := ParseTarget(rawTarget)
	if err != nil {
		return Result{Target: rawTarget, Status: StatusError, Error: err.Error()}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	// Do not send IP literals in SNI per RFC 6066.
	serverName := target.Host
	if net.ParseIP(target.Host) != nil {
		serverName = ""
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // Always inspect expired, self-signed, or mismatched certs.
			MinVersion:         tls.VersionTLS10,
		},
	}

	conn, err := dialer.DialContext(dialCtx, "tcp", target.Addr)
	if err != nil {
		return Result{Target: target.Raw, Host: target.Host, Port: target.Port, Status: StatusError, Error: err.Error()}
	}
	defer conn.Close()

	return EvaluateState(target, conn.(*tls.Conn).ConnectionState(), nowFn().UTC(), cfg.WarnDays, cfg.FailDays)
}

// EvaluateState extracts certificate metadata and determines health status.
func EvaluateState(target Target, state tls.ConnectionState, now time.Time, warnDays, failDays int) Result {
	res := Result{
		Target:      target.Raw,
		Host:        target.Host,
		Port:        target.Port,
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		ChainLength: len(state.PeerCertificates),
	}
	if state.Version != 0 {
		res.TLSVersion = tls.VersionName(state.Version)
	}
	if len(state.PeerCertificates) == 0 {
		res.Status = StatusError
		res.Error = "server presented no certificates"
		return res
	}

	leaf := state.PeerCertificates[0]
	notBefore, notAfter := leaf.NotBefore.UTC(), leaf.NotAfter.UTC()

	res.SubjectCN = leaf.Subject.CommonName
	res.SANs = extractSANs(leaf)
	res.Issuer = formatIssuer(leaf)
	res.NotBefore = &notBefore
	res.NotAfter = &notAfter
	res.DaysRemaining = int(math.Floor(notAfter.Sub(now).Hours() / 24))
	res.Expired = now.After(notAfter)
	res.SelfSigned = isSelfSigned(leaf)
	res.HostnameMismatch = leaf.VerifyHostname(target.Host) != nil

	res.Status = StatusOK
	addIssue := func(status, msg string) {
		if status == StatusFail || res.Status != StatusFail {
			res.Status = status
		}
		res.Issues = append(res.Issues, msg)
	}

	switch {
	case res.Expired:
		addIssue(StatusFail, "expired")
	case now.Before(notBefore):
		addIssue(StatusFail, "not yet valid")
	case res.DaysRemaining <= failDays:
		addIssue(StatusFail, fmt.Sprintf("expires in %dd (<= %dd)", res.DaysRemaining, failDays))
	case res.DaysRemaining <= warnDays:
		addIssue(StatusWarn, fmt.Sprintf("expires in %dd (<= %dd)", res.DaysRemaining, warnDays))
	}
	if res.HostnameMismatch {
		addIssue(StatusFail, "hostname mismatch")
	}
	if res.SelfSigned {
		addIssue(StatusWarn, "self-signed")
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
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}
