// Package scanner implements IIS 8.3 short filename enumeration.
//
// The technique abuses the tilde (~) wildcard handling of Microsoft IIS: a
// request for a path containing wildcards and a tilde lets an attacker learn
// whether an 8.3 short name (e.g. PROGRA~1) exists, and then recover it one
// character at a time using `*` (multi-character) and `?` (single-character)
// wildcards.
package scanner

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// Defaults used when Options fields are left at their zero value.
const (
	DefaultConcurrency = 20
	DefaultTimeout     = 10 * time.Second
	DefaultRetries     = 2
	DefaultMaxDepth    = 4

	// DefaultChars is the default filename character set, ordered roughly by
	// frequency in English so the most likely candidates are tried first.
	// The '%' character is intentionally excluded: IIS has a quirk where
	// characters following a percent sign can produce false positives.
	DefaultChars    = "ETAOINSHRDLUCMFWYPVBGKJQXZ0123456789-_$!~#'&()@^{}"
	DefaultExtChars = DefaultChars

	// DefaultUserAgent is sent unless overridden with Options.UserAgent.
	DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)

// Finding kinds.
const (
	KindFile = "file"
	KindDir  = "dir"
)

// Autocomplete / long-name resolution modes.
const (
	AutocompleteAuto   = "auto"
	AutocompleteMethod = "method"
	AutocompleteStatus = "status"
	AutocompleteNone   = "none"
)

// Options configures a Scanner. The zero value of most fields selects a
// sensible default; see Normalize for details.
type Options struct {
	// Concurrency is the maximum number of in-flight HTTP requests.
	Concurrency int
	// Timeout is the per-request timeout.
	Timeout time.Duration
	// Retries is the number of retries for requests that fail at the
	// transport level (0 disables retries).
	Retries int

	// Insecure disables TLS certificate verification.
	Insecure bool
	// ProxyURL is an optional proxy URL (http, https, socks5).
	ProxyURL string
	// Headers holds extra request headers in "Name: Value" form.
	Headers []string
	// Cookie is a raw Cookie header value.
	Cookie string
	// UserAgent overrides the default User-Agent header.
	UserAgent string
	// BasicAuth is an optional "user:password" pair for HTTP Basic auth.
	BasicAuth string

	// Chars is the character set enumerated for filename parts.
	Chars string
	// ExtChars is the character set enumerated for extension parts.
	ExtChars string

	// Method forces the HTTP method used for wildcard probes. Empty means
	// automatically try a list of methods.
	Method string
	// Suffix forces the suffix appended to wildcard probes ("" is a valid
	// forced suffix). Nil means automatically try a list of suffixes.
	Suffix *string
	// Patience controls detection thoroughness: 0 = quick, 1 = thorough.
	Patience int

	// NoRecurse disables scanning of discovered directories.
	NoRecurse bool
	// MaxDepth limits directory recursion depth (0 = root only).
	MaxDepth int

	// Autocomplete selects how discovered short names are resolved to long
	// names: auto, method, status or none.
	Autocomplete string
	// Wordlists are paths to extra wordlists of candidate long names.
	Wordlists []string
	// NoBuiltinWordlist disables the embedded wordlist.
	NoBuiltinWordlist bool

	// DetectOnly stops after the vulnerability detection stage.
	DetectOnly bool
}

// Normalize applies defaults and validates the options.
func (o *Options) Normalize() error {
	if o.Concurrency <= 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Retries < 0 {
		o.Retries = 0
	}
	if o.UserAgent == "" {
		o.UserAgent = DefaultUserAgent
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.Patience < 0 {
		o.Patience = 0
	}
	if o.Patience > 1 {
		o.Patience = 1
	}

	o.Autocomplete = strings.ToLower(strings.TrimSpace(o.Autocomplete))
	if o.Autocomplete == "" {
		o.Autocomplete = AutocompleteAuto
	}
	switch o.Autocomplete {
	case AutocompleteAuto, AutocompleteMethod, AutocompleteStatus, AutocompleteNone:
	default:
		return fmt.Errorf("invalid autocomplete mode %q (want auto, method, status or none)", o.Autocomplete)
	}

	o.Method = strings.ToUpper(strings.TrimSpace(o.Method))
	if o.Method != "" && !validToken(o.Method) {
		return fmt.Errorf("invalid HTTP method %q", o.Method)
	}

	chars, err := sanitizeChars(o.Chars, DefaultChars)
	if err != nil {
		return fmt.Errorf("invalid --chars: %w", err)
	}
	o.Chars = chars

	extChars, err := sanitizeChars(o.ExtChars, DefaultExtChars)
	if err != nil {
		return fmt.Errorf("invalid --ext-chars: %w", err)
	}
	o.ExtChars = extChars

	if o.BasicAuth != "" && !strings.Contains(o.BasicAuth, ":") {
		return fmt.Errorf("invalid basic auth %q (want user:password)", o.BasicAuth)
	}
	if o.ProxyURL != "" {
		normalized, err := NormalizeProxyURL(o.ProxyURL)
		if err != nil {
			return err
		}
		o.ProxyURL = normalized
	}
	for _, h := range o.Headers {
		if !strings.Contains(h, ":") {
			return fmt.Errorf("invalid header %q (want \"Name: Value\")", h)
		}
	}
	return nil
}

// badShortNameChars are characters that can never appear in an 8.3 name part.
const badShortNameChars = `. *?/\:<>\|"`

// sanitizeChars upper-cases, de-duplicates and filters a character set.
func sanitizeChars(in, fallback string) (string, error) {
	if in == "" {
		in = fallback
	}
	in = strings.ToUpper(in)
	var b strings.Builder
	seen := make(map[rune]bool, len(in))
	for _, r := range in {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			continue
		}
		if r < 128 && strings.ContainsRune(badShortNameChars, r) {
			continue
		}
		if seen[r] {
			continue
		}
		seen[r] = true
		b.WriteRune(r)
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("no usable characters")
	}
	return b.String(), nil
}

// validToken reports whether s is a valid HTTP method / header token.
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r > 127 {
			return false
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

// TargetInfo describes a scanned target and its server fingerprint.
type TargetInfo struct {
	URL       string `json:"url"`
	Server    string `json:"server,omitempty"`
	ASPNet    string `json:"aspnet_version,omitempty"`
	PoweredBy string `json:"powered_by,omitempty"`
	Status    int    `json:"probe_status,omitempty"`
	Reachable bool   `json:"reachable"`
	Redirect  string `json:"redirect,omitempty"`
	// RedirectFollowed is true when Redirect is the URL actually being scanned
	// (the fingerprint probe was redirected there and ShortX followed it).
	RedirectFollowed bool   `json:"redirect_followed,omitempty"`
	Error            string `json:"error,omitempty"`
}

// Detection holds the calibrated wildcard-probe parameters for one directory.
type Detection struct {
	Method    string            `json:"method"`
	Suffix    string            `json:"suffix"`
	Tildes    []string          `json:"tildes"`
	Pos       int               `json:"status_pos"`
	Neg       int               `json:"status_neg"`
	FileChars map[string]string `json:"file_chars,omitempty"`
	ExtChars  map[string]string `json:"ext_chars,omitempty"`
}

// DetectionInfo is reported for every directory that is probed.
type DetectionInfo struct {
	Target     string            `json:"target"`
	URL        string            `json:"url"`
	Dir        string            `json:"dir"`
	Vulnerable bool              `json:"vulnerable"`
	Method     string            `json:"method,omitempty"`
	Suffix     string            `json:"suffix,omitempty"`
	Tildes     []string          `json:"tildes,omitempty"`
	StatusPos  int               `json:"status_pos,omitempty"`
	StatusNeg  int               `json:"status_neg,omitempty"`
	FileChars  map[string]string `json:"file_chars,omitempty"`
	ExtChars   map[string]string `json:"ext_chars,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// Finding is a single discovered 8.3 short name (optionally resolved to its
// long filename).
type Finding struct {
	Target   string `json:"target"`
	URL      string `json:"url"`
	Dir      string `json:"dir"`
	Name     string `json:"name"`
	Pattern  string `json:"pattern"`
	Kind     string `json:"kind"`
	Partial  bool   `json:"partial"`
	Tilde    string `json:"tilde"`
	FilePart string `json:"file_part"`
	ExtPart  string `json:"ext_part,omitempty"`
	Resolved bool   `json:"resolved"`
	FullName string `json:"fullname,omitempty"`
	FullURL  string `json:"full_url,omitempty"`

	// Sensitivity and response inspection results (resolved files only).
	Sensitive       bool   `json:"sensitive,omitempty"`
	SensitiveReason string `json:"sensitive_reason,omitempty"`
	Accessible      bool   `json:"accessible,omitempty"`
	HTTPStatus      int    `json:"http_status,omitempty"`
}

// Alert kinds.
const (
	AlertSensitive   = "sensitive"
	AlertInteresting = "interesting"
)

// Alert reports an interesting or sensitive observation, for example an
// accessible configuration file, an exposed stack trace or a directory listing.
type Alert struct {
	Target string `json:"target"`
	URL    string `json:"url"`
	Kind   string `json:"kind"` // "sensitive" or "interesting"
	Reason string `json:"reason"`
	Status int    `json:"status,omitempty"`
}

// Summary aggregates statistics for a whole Scan call.
type Summary struct {
	Targets    int   `json:"targets"`
	Reachable  int   `json:"reachable"`
	Vulnerable int   `json:"vulnerable"`
	Skipped    int   `json:"skipped"`
	Findings   int   `json:"findings"`
	Files      int   `json:"files"`
	Dirs       int   `json:"dirs"`
	Resolved   int   `json:"resolved"`
	Sensitive  int   `json:"sensitive"`
	Alerts     int   `json:"alerts"`
	Requests   int64 `json:"requests"`
	Retries    int64 `json:"retries"`
	Errors     int64 `json:"errors"`
	DurationMs int64 `json:"duration_ms"`
}

// DirSummary reports the outcome of enumerating one directory.
type DirSummary struct {
	Target   string `json:"target"`
	URL      string `json:"url"`
	Dir      string `json:"dir"`
	Depth    int    `json:"depth"`
	Findings int    `json:"findings"`
	Dirs     int    `json:"dirs"`
}

// LogEntry is a diagnostic message emitted during a scan.
type LogEntry struct {
	Level   string `json:"level"`
	Message string `json:"message"`
}

// Events is a set of optional callbacks invoked by a Scanner. Any callback
// may be nil. Callbacks can be invoked concurrently from multiple goroutines
// and must be safe for concurrent use.
type Events struct {
	OnTarget    func(TargetInfo)
	OnDetection func(DetectionInfo)
	OnFinding   func(Finding)
	OnAlert     func(Alert)
	OnDirDone   func(DirSummary)
	OnLog       func(LogEntry)
	OnDone      func(Summary)
}

// NormalizeProxyURL validates a proxy URL and returns it with an explicit
// scheme. A missing scheme defaults to http://, so values such as
// "127.0.0.1:8080" (as displayed by Burp Suite) work directly.
func NormalizeProxyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	candidate := raw
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + strings.TrimPrefix(candidate, "//")
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid proxy URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "socks5":
	case "socks5h":
		// Go's HTTP transport only recognises "socks5"; it resolves host names
		// through the proxy anyway, so socks5h is mapped to socks5 for
		// compatibility with Go versions that reject the socks5h scheme.
		scheme = "socks5"
	default:
		return "", fmt.Errorf("invalid proxy URL %q: unsupported scheme %q (want http, https or socks5)", raw, u.Scheme)
	}
	u.Scheme = scheme
	return u.String(), nil
}

// NormalizeTarget turns a user supplied target into a canonical base URL that
// always ends with a slash. Query strings and fragments are dropped, and
// https:// is assumed when no scheme is given.
func NormalizeTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty target")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid target %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("invalid target %q: unsupported scheme %q", raw, u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("invalid target %q: missing host", raw)
	}
	u.Scheme = scheme
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	u.RawPath = ""

	p := u.Path
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	u.Path = p
	return u.String(), nil
}
