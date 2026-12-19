package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// httpResult is the small subset of an HTTP response the scanner needs.
type httpResult struct {
	Status   int
	Header   http.Header
	Location string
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
}

func newClient(opts *Options, stats *clientStats) (*client, error) {
	c := &client{
		sem:     make(chan struct{}, opts.Concurrency),
		baseHdr: make(http.Header),
		ua:      opts.UserAgent,
		cookie:  opts.Cookie,
		auth:    opts.BasicAuth,
		retries: opts.Retries,
		stats:   stats,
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

	c.hc = &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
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
		return nil, err, true
	}
	c.stats.requests.Add(1)
	if c.trace != nil {
		c.trace("< %d %s %s", resp.StatusCode, method, rawURL)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	return &httpResult{
		Status:   resp.StatusCode,
		Header:   resp.Header,
		Location: resp.Header.Get("Location"),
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
