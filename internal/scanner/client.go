package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// httpResult is the small subset of an HTTP response the scanner needs.
type httpResult struct {
	Status        int
	Header        http.Header
	Location      string
	Body          []byte // capped response body used for differential fingerprinting
	Truncated     bool
	ContentLength int64 // parsed Content-Length header, -1 when absent/invalid
}

// clientStats holds atomic counters shared by all requests of a scan.
type clientStats struct {
	requests atomic.Int64
	retries  atomic.Int64
	errors   atomic.Int64
}

// client is the HTTP layer of the scanner. It enforces a global concurrency
// limit, never follows redirects (redirect responses are meaningful to the
// enumeration logic) and retries transport-level failures.
type client struct {
	hc      *http.Client
	sem     chan struct{}
	baseHdr http.Header
	host    string
	ua      string
	cookie  string
	auth    string
	retries int
	stats   *clientStats
	trace   func(format string, args ...any)

	proxyURL string // configured proxy URL (empty when none was given)
	insecure bool   // TLS verification disabled by the user
	proxyCA  string // subject CN of an interception CA trusted from the proxy
}

func newClient(opts *Options, stats *clientStats) (*client, error) {
	c := &client{
		sem:      make(chan struct{}, opts.Concurrency),
		baseHdr:  make(http.Header),
		ua:       opts.UserAgent,
		cookie:   opts.Cookie,
		auth:     opts.BasicAuth,
		retries:  opts.Retries,
		stats:    stats,
		proxyURL: opts.ProxyURL,
		insecure: opts.Insecure,
	}

	for _, raw := range opts.Headers {
		name, value, ok := strings.Cut(raw, ":")
		if !ok {
			return nil, fmt.Errorf("invalid header %q (want \"Name: Value\")", raw)
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "" {
			return nil, fmt.Errorf("invalid header %q: empty name", raw)
		}
		if strings.EqualFold(name, "Host") {
			c.host = value
			continue
		}
		c.baseHdr.Add(name, value)
	}

	proxy := http.ProxyFromEnvironment
	if opts.ProxyURL != "" {
		pu, err := url.Parse(opts.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %q: %w", opts.ProxyURL, err)
		}
		proxy = http.ProxyURL(pu)
	}

	transport := &http.Transport{
		Proxy:                 proxy,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: opts.Insecure, MinVersion: tls.VersionTLS10}, //nolint:gosec // scanning legacy IIS servers requires talking to them
		MaxIdleConns:          opts.Concurrency * 2,
		MaxIdleConnsPerHost:   opts.Concurrency,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper), // force HTTP/1.1; HTTP/2 rejects some wildcard paths
		ExpectContinueTimeout: time.Second,
	}

	// When an explicit HTTP proxy is used, ask it for its interception CA at
	// Burp Suite's well-known URL (http://burp/cert). If a valid CA is served,
	// trust it in addition to the system roots so HTTPS targets intercepted by
	// the proxy work without disabling certificate verification.
	if opts.ProxyURL != "" && !opts.Insecure {
		if ca := fetchProxyCA(transport); ca != nil {
			roots, err := x509.SystemCertPool()
			if err != nil || roots == nil {
				roots = x509.NewCertPool()
			}
			roots.AddCert(ca)
			transport.TLSClientConfig.RootCAs = roots
			c.proxyCA = ca.Subject.CommonName
		}
	}

	c.hc = &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
}

// fetchProxyCA requests the proxy's interception CA certificate from Burp
// Suite's well-known URL http://burp/cert, using the configured proxy. It
// returns nil when the proxy does not serve a valid CA certificate.
func fetchProxyCA(transport *http.Transport) *x509.Certificate {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://burp/cert", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "ShortX")

	hc := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil
	}
	return parseProxyCA(data)
}

// parseProxyCA accepts a DER or PEM encoded CA certificate.
func parseProxyCA(data []byte) *x509.Certificate {
	if cert, err := x509.ParseCertificate(data); err == nil && cert.IsCA {
		return cert
	}
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil && cert.IsCA {
			return cert
		}
	}
	return nil
}

// isTLSCertError reports whether err is an X.509 certificate verification
// failure (unknown authority, wrong host name or invalid certificate).
func isTLSCertError(err error) bool {
	var verifyErr *tls.CertificateVerificationError
	if errors.As(err, &verifyErr) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return true
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		return true
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		return true
	}
	// Platform verifiers (for example macOS with Go 1.27+) may return plain
	// errors with messages such as "x509: <host> certificate is not trusted".
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "x509:") &&
		(strings.Contains(msg, "certificate") || strings.Contains(msg, "unknown authority"))
}

func (c *client) close() {
	c.hc.CloseIdleConnections()
}

// do performs an HTTP request with the given method and returns the response
// status/headers. The response body is drained (up to a limit) and closed so
// connections can be reused.
func (c *client) do(ctx context.Context, method, rawURL string) (*httpResult, error) {
	var lastErr error
	for attempt := 0; attempt <= c.retries; attempt++ {
		if attempt > 0 {
			c.stats.retries.Add(1)
			timer := time.NewTimer(time.Duration(attempt) * 150 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		res, err, retryable := c.once(ctx, method, rawURL)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retryable || ctx.Err() != nil {
			break
		}
	}
	c.stats.errors.Add(1)
	return nil, lastErr
}

func (c *client) once(ctx context.Context, method, rawURL string) (*httpResult, error, bool) {
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err(), false
	}
	defer func() { <-c.sem }()

	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		// Invalid method or URL: retrying will not help.
		return nil, err, false
	}
	if c.ua != "" && len(c.baseHdr.Values("User-Agent")) == 0 {
		req.Header.Set("User-Agent", c.ua)
	}
	if c.cookie != "" && len(c.baseHdr.Values("Cookie")) == 0 {
		req.Header.Set("Cookie", c.cookie)
	}
	for name, values := range c.baseHdr {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	if c.auth != "" && req.Header.Get("Authorization") == "" {
		if user, pass, ok := strings.Cut(c.auth, ":"); ok {
			req.SetBasicAuth(user, pass)
		}
	}
	if c.host != "" {
		req.Host = c.host
	}

	if c.trace != nil {
		c.trace("> %s %s", method, rawURL)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if isTLSCertError(err) {
			// Certificate verification failures are deterministic; retrying is
			// pointless. Explain how to handle HTTPS interception proxies.
			if c.proxyURL != "" && !c.insecure {
				err = fmt.Errorf("%w (hint: the proxy re-signs HTTPS traffic; Burp's CA is trusted automatically via http://burp/cert — if verification still fails, e.g. for a bare-IP target without an IP SAN, use -k or trust the proxy CA)", err)
			}
			return nil, err, false
		}
		msg := strings.ToLower(err.Error())
		if c.proxyURL != "" && strings.HasPrefix(strings.ToLower(c.proxyURL), "socks") &&
			(errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused")) {
			host := c.proxyURL
			if u, perr := url.Parse(c.proxyURL); perr == nil && u.Host != "" {
				host = u.Host
			}
			return nil, fmt.Errorf("%w (hint: is the SOCKS5/Tor proxy running at %s?)", err, host), false
		}
		return nil, err, true
	}
	c.stats.requests.Add(1)
	if c.trace != nil {
		c.trace("< %d %s %s", resp.StatusCode, method, rawURL)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyCapture+1))
	truncated := len(body) > maxResponseBodyCapture
	if truncated {
		body = body[:maxResponseBodyCapture]
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	declared := int64(-1)
	if resp.ContentLength >= 0 {
		declared = resp.ContentLength
	}

	return &httpResult{
		Status:        resp.StatusCode,
		Header:        resp.Header,
		Location:      resp.Header.Get("Location"),
		Body:          body,
		Truncated:     truncated,
		ContentLength: declared,
	}, nil, false
}

// escapeName percent-encodes every byte that is not an RFC 3986 unreserved
// character. Spaces become %20 (not "+", which IIS sometimes mishandles) and
// characters that are significant inside URLs ("#", "&", "'", "!") are safely
// encoded while "." and "~" stay readable.
func escapeName(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			b.WriteByte(ch)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[ch>>4])
		b.WriteByte(hex[ch&0x0f])
	}
	return b.String()
}
