// Package cli implements the ShortX command line interface.
package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zapstiko/shortx/internal/scanner"
	"github.com/zapstiko/shortx/internal/updater"
	"github.com/zapstiko/shortx/internal/version"
)

// config holds all parsed command line values.
type config struct {
	urls         []string
	addURLs      []string
	listFiles    []string
	headers      []string
	cookie       string
	userAgent    string
	auth         string
	proxy        string
	tor          bool
	torProxy     *string
	insecure     bool
	concurrency  int
	timeout      int
	retries      int
	patience     int
	method       string
	suffix       *string
	chars        string
	extChars     string
	noRecurse    bool
	depth        int
	detectOnly   bool
	autocomplete string
	wordlists    []string
	noBuiltin    bool
	fullURL      bool
	format       string
	jsonOut      bool
	output       string
	noColor      bool
	quiet        bool
	verbose      int
	update       bool
	help         bool
	version      bool
}

func defaultConfig() config {
	return config{
		concurrency:  scanner.DefaultConcurrency,
		timeout:      int(scanner.DefaultTimeout / time.Second),
		retries:      scanner.DefaultRetries,
		patience:     0,
		chars:        scanner.DefaultChars,
		extChars:     scanner.DefaultExtChars,
		depth:        scanner.DefaultMaxDepth,
		autocomplete: scanner.AutocompleteAuto,
		format:       "human",
		fullURL:      true,
	}
}

// Run executes the ShortX CLI and returns the process exit code:
// 0 on success, 1 on runtime failure, 2 on usage or configuration errors and
// 130 when interrupted.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stderr)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		printHelp(stdout)
		return 0
	case "version", "--version", "-V":
		fmt.Fprintln(stdout, version.String())
		return 0
	case "scan", "detect", "check":
		fmt.Fprintf(stderr, "error: the %q subcommand has been removed; run `shortx [flags] <url>` directly (see `shortx --help`)\n", args[0])
		return 2
	case "update":
		fmt.Fprintln(stderr, "error: use the update flag instead: shortx --update")
		return 2
	}
	return run(args, stdout, stderr)
}

// updateFunc is a variable so tests can stub out the network-facing updater.
var updateFunc = updater.Update

// runUpdate replaces the installed ShortX binary with the latest release.
func runUpdate(cfg config, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if _, err := updateFunc(ctx, updater.Options{
		CurrentVersion: version.Version,
		ProxyURL:       cfg.proxy,
		Stdout:         stdout,
	}); err != nil {
		fmt.Fprintf(stderr, "error: update failed: %v\n", err)
		fmt.Fprintln(stderr, "hint: if ShortX is installed in a system directory (e.g. /usr/local/bin), re-run with sudo")
		return 1
	}
	return 0
}

func usageError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "error: %s\n\nRun `shortx --help` for usage.\n", fmt.Sprintf(format, args...))
	return 2
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg := defaultConfig()
	positional, err := parseArgs(args, flagDefs(&cfg))
	if err != nil {
		return usageError(stderr, "%v", err)
	}
	if cfg.help {
		printHelp(stdout)
		return 0
	}
	if cfg.version {
		fmt.Fprintln(stdout, version.String())
		return 0
	}
	if cfg.tor || cfg.torProxy != nil {
		if cfg.proxy != "" {
			return usageError(stderr, "--proxy and --tor cannot be used together")
		}
		addr := "127.0.0.1:9050"
		if cfg.torProxy != nil {
			addr = strings.TrimSpace(*cfg.torProxy)
			if addr == "" {
				return usageError(stderr, "--tor-proxy requires an address")
			}
		}
		if !strings.Contains(addr, "://") {
			addr = "socks5://" + strings.TrimPrefix(addr, "//")
		}
		cfg.proxy = addr
	}
	if cfg.proxy != "" {
		normalized, err := scanner.NormalizeProxyURL(cfg.proxy)
		if err != nil {
			return usageError(stderr, "%v", err)
		}
		cfg.proxy = normalized
	}
	if cfg.update {
		return runUpdate(cfg, stdout, stderr)
	}

	if cfg.jsonOut {
		cfg.format = "json"
	}
	cfg.format = strings.ToLower(strings.TrimSpace(cfg.format))
	if cfg.format != "human" && cfg.format != "json" {
		return usageError(stderr, "invalid --format %q (want human or json)", cfg.format)
	}
	cfg.autocomplete = strings.ToLower(strings.TrimSpace(cfg.autocomplete))
	switch cfg.autocomplete {
	case scanner.AutocompleteAuto, scanner.AutocompleteMethod, scanner.AutocompleteStatus, scanner.AutocompleteNone:
	default:
		return usageError(stderr, "invalid --autocomplete %q (want auto, method, status or none)", cfg.autocomplete)
	}
	switch {
	case cfg.concurrency < 1 || cfg.concurrency > 500:
		return usageError(stderr, "--concurrency must be between 1 and 500")
	case cfg.timeout < 1 || cfg.timeout > 3600:
		return usageError(stderr, "--timeout must be between 1 and 3600 seconds")
	case cfg.retries < 0 || cfg.retries > 20:
		return usageError(stderr, "--retries must be between 0 and 20")
	case cfg.patience < 0 || cfg.patience > 1:
		return usageError(stderr, "--patience must be 0 (quick) or 1 (thorough)")
	case cfg.depth < 0 || cfg.depth > 32:
		return usageError(stderr, "--depth must be between 0 and 32")
	}
	if cfg.depth == 0 {
		cfg.noRecurse = true
	}

	// Collect targets from --url/--add-url flags, positional arguments and
	// @files, then from --list files.
	rawTargets := append([]string{}, cfg.urls...)
	rawTargets = append(rawTargets, cfg.addURLs...)
	rawTargets = append(rawTargets, positional...)
	var targets []string
	for _, t := range rawTargets {
		if strings.HasPrefix(t, "@") {
			lines, err := readTargetFile(strings.TrimPrefix(t, "@"))
			if err != nil {
				return usageError(stderr, "%v", err)
			}
			targets = append(targets, lines...)
			continue
		}
		targets = append(targets, t)
	}
	for _, path := range cfg.listFiles {
		lines, err := readTargetFile(path)
		if err != nil {
			return usageError(stderr, "%v", err)
		}
		targets = append(targets, lines...)
	}
	if len(targets) == 0 {
		return usageError(stderr, "no target URLs provided")
	}

	rep, err := newReporter(outConfig{
		stdout:  stdout,
		format:  cfg.format,
		color:   colorsEnabled(stdout, cfg.format, cfg.noColor),
		quiet:   cfg.quiet,
		verbose: cfg.verbose,
		fullURL: cfg.fullURL,
		output:  cfg.output,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	opts := scanner.Options{
		Concurrency:       cfg.concurrency,
		Timeout:           time.Duration(cfg.timeout) * time.Second,
		Retries:           cfg.retries,
		Insecure:          cfg.insecure,
		ProxyURL:          cfg.proxy,
		Headers:           cfg.headers,
		Cookie:            cfg.cookie,
		UserAgent:         cfg.userAgent,
		BasicAuth:         cfg.auth,
		Chars:             cfg.chars,
		ExtChars:          cfg.extChars,
		Method:            cfg.method,
		Suffix:            cfg.suffix,
		Patience:          cfg.patience,
		NoRecurse:         cfg.noRecurse,
		MaxDepth:          cfg.depth,
		Autocomplete:      cfg.autocomplete,
		Wordlists:         cfg.wordlists,
		NoBuiltinWordlist: cfg.noBuiltin,
		DetectOnly:        cfg.detectOnly,
	}

	s, err := scanner.New(opts, rep.events())
	if err != nil {
		_ = rep.Close()
		return usageError(stderr, "%v", err)
	}
	defer s.Close()

	rep.printBanner()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sum := s.Scan(ctx, targets)

	if err := rep.Close(); err != nil {
		fmt.Fprintf(stderr, "error: writing output: %v\n", err)
		return 1
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "interrupted")
		return 130
	}
	if sum.Reachable == 0 {
		return 1
	}
	return 0
}

// readTargetFile reads one target per line, skipping blank lines and comments.
func readTargetFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read target list %q: %w", path, err)
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read target list %q: %w", path, err)
	}
	return out, nil
}

// autocompleteFlag accepts an optional mode; an omitted mode selects "auto".
func autocompleteFlag(dst *string) func(string) error {
	return func(v string) error {
		v = strings.TrimSpace(v)
		if v == "" {
			v = scanner.AutocompleteAuto
		}
		*dst = v
		return nil
	}
}

// acceptAutocompleteValue decides whether the token following --autocomplete /
// -r is its mode. Known modes are always consumed; URL-like tokens (for example
// "--autocomplete https://host/" or "--autocomplete 10.0.0.5") are left as
// positional targets, and other words are consumed so the mode validation
// reports a helpful error.
func acceptAutocompleteValue(next string) bool {
	if strings.HasPrefix(next, "-") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(next)) {
	case scanner.AutocompleteAuto, scanner.AutocompleteMethod, scanner.AutocompleteStatus, scanner.AutocompleteNone:
		return true
	}
	return !strings.ContainsAny(next, ".:/@")
}

func flagDefs(c *config) []*flagDef {
	return []*flagDef{
		// Targets and HTTP options.
		{long: "url", short: "u", arg: "URL", usage: "target URL (repeatable; positional arguments also accepted)", set: sliceFlag(&c.urls)},
		{long: "add-url", short: "a", arg: "URL", usage: "add a target URL (repeatable; alias for --url)", set: sliceFlag(&c.addURLs)},
		{long: "list", short: "l", arg: "FILE", usage: "read target URLs from FILE, one per line (repeatable)", set: sliceFlag(&c.listFiles)},
		{long: "header", short: "H", arg: "HEADER", usage: "extra request header, e.g. \"Host: example.com\" (repeatable)", set: sliceFlag(&c.headers)},
		{long: "cookie", short: "b", arg: "STRING", usage: "raw Cookie header value", set: stringFlag(&c.cookie)},
		{long: "user-agent", short: "A", arg: "STRING", usage: "User-Agent header", set: stringFlag(&c.userAgent)},
		{long: "auth", arg: "USER:PASS", usage: "HTTP Basic authentication credentials", set: stringFlag(&c.auth)},
		{long: "proxy", short: "x", arg: "URL", usage: "proxy URL (http, https or socks5)", set: stringFlag(&c.proxy)},
		{long: "tor", usage: "route requests through Tor (SOCKS5 proxy at 127.0.0.1:9050)", set: boolFlag(&c.tor)},
		{long: "tor-proxy", arg: "ADDR", usage: "Tor SOCKS5 proxy address (default 127.0.0.1:9050; Tor Browser uses 127.0.0.1:9150)", set: optionalStringFlag(&c.torProxy)},
		{long: "insecure", short: "k", usage: "do not verify TLS certificates", set: boolFlag(&c.insecure)},
		{long: "timeout", short: "t", arg: "SECONDS", usage: "per-request timeout", set: intFlag(&c.timeout)},
		{long: "retries", arg: "N", usage: "retries for failed requests", set: intFlag(&c.retries)},
		{long: "concurrency", short: "c", arg: "N", usage: "maximum concurrent HTTP requests", set: intFlag(&c.concurrency)},

		// Detection and enumeration.
		{long: "detect-only", short: "d", usage: "stop after vulnerability detection (no enumeration)", set: boolFlag(&c.detectOnly)},
		{long: "patience", short: "p", arg: "LEVEL", usage: "detection thoroughness: 0 = quick, 1 = thorough", set: intFlag(&c.patience)},
		{long: "method", arg: "METHOD", usage: "force the HTTP method used for wildcard probes", set: stringFlag(&c.method)},
		{long: "suffix", arg: "SUFFIX", usage: "force the suffix appended to wildcard probes (\"\" is valid)", set: optionalStringFlag(&c.suffix)},
		{long: "chars", arg: "CHARS", usage: "filename characters to enumerate", set: stringFlag(&c.chars)},
		{long: "ext-chars", arg: "CHARS", usage: "extension characters to enumerate", set: stringFlag(&c.extChars)},
		{long: "no-recurse", short: "n", usage: "do not scan discovered directories", set: boolFlag(&c.noRecurse)},
		{long: "depth", arg: "N", usage: "maximum directory recursion depth (0 = root only)", set: intFlag(&c.depth)},

		// Long-name resolution.
		{long: "autocomplete", short: "r", arg: "MODE", usage: "long-name resolution: auto, method, status or none", set: autocompleteFlag(&c.autocomplete), optValue: true, acceptNext: acceptAutocompleteValue},
		{long: "wordlist", short: "w", arg: "FILE", usage: "extra wordlist of candidate long names (repeatable)", set: sliceFlag(&c.wordlists)},
		{long: "no-builtin-wordlist", usage: "disable the embedded wordlist and IIS extension list", set: boolFlag(&c.noBuiltin)},
		// --full-url is accepted for backwards compatibility; full URLs are
		// shown by default (see --no-full-url).
		{long: "full-url", short: "F", usage: "print resolved full URLs (default)", set: boolFlag(&c.fullURL)},
		{long: "no-full-url", usage: "print bare resolved names instead of full URLs", set: negBoolFlag(&c.fullURL)},

		// Output.
		{long: "format", arg: "FORMAT", usage: "output format: human or json (NDJSON events)", set: stringFlag(&c.format)},
		{long: "json", usage: "shorthand for --format json", set: boolFlag(&c.jsonOut)},
		{long: "output", short: "o", arg: "FILE", usage: "write results to FILE (matching --format, without colors)", set: stringFlag(&c.output)},
		{long: "no-color", usage: "disable ANSI colors", set: boolFlag(&c.noColor)},
		{long: "quiet", short: "q", usage: "only print findings", set: boolFlag(&c.quiet)},
		{long: "verbose", short: "v", usage: "show all scanning activity (requests, responses, checks, candidates, resolution)", set: countFlag(&c.verbose)},

		// Update and misc.
		{long: "update", short: "U", usage: "update the installed shortx binary to the latest release and exit", set: boolFlag(&c.update)},
		{long: "version", short: "V", usage: "print version and exit", set: boolFlag(&c.version)},
		{long: "help", short: "h", usage: "show this help and exit", set: boolFlag(&c.help)},
	}
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, `%s — IIS 8.3 short filename enumeration
by %s

USAGE
  shortx [flags] <url|@file>...

  Targets may be URLs or host names (https:// is assumed when no scheme is
  given). Arguments starting with @, and files passed with -l/--list, contain
  one target per line. Use -u/--url or -a/--add-url to add targets explicitly.

TARGETS AND HTTP
  -u, --url URL               target URL (repeatable; positional arguments also accepted)
  -a, --add-url URL           add a target URL (repeatable; alias for --url)
  -l, --list FILE             read target URLs from FILE, one per line (repeatable)
  -H, --header "Name: Value"  extra request header (repeatable)
  -b, --cookie STRING         raw Cookie header value
  -A, --user-agent STRING     User-Agent header (default: a recent desktop Chrome UA)
      --auth USER:PASS        HTTP Basic authentication credentials
  -x, --proxy URL             proxy URL, e.g. 127.0.0.1:8080 (http, https, socks5; Burp CA trusted automatically)
      --tor                   route requests through Tor (SOCKS5 at 127.0.0.1:9050)
      --tor-proxy ADDR        Tor SOCKS5 proxy address (default 127.0.0.1:9050; Tor Browser: 127.0.0.1:9150)
  -k, --insecure              do not verify TLS certificates
  -t, --timeout SECONDS       per-request timeout (default %d)
      --retries N             retries for failed requests (default %d)
  -c, --concurrency N         maximum concurrent HTTP requests (default %d)

DETECTION AND ENUMERATION
  -d, --detect-only           stop after vulnerability detection (no enumeration)
  -p, --patience LEVEL        detection thoroughness: 0 = quick, 1 = thorough (default 0)
      --method METHOD         force the HTTP method used for wildcard probes
      --suffix SUFFIX         force the suffix appended to wildcard probes ("" is valid)
      --chars CHARS           filename characters to enumerate
                              (default: %s)
      --ext-chars CHARS       extension characters to enumerate (default: built-in set)
  -n, --no-recurse            do not scan discovered directories
      --depth N               maximum directory recursion depth (default %d; 0 = root only)

LONG-NAME RESOLUTION
  -r, --autocomplete [MODE]   auto, method, status or none (default auto)
  -w, --wordlist FILE         extra wordlist of candidate long names (repeatable)
      --no-builtin-wordlist   disable the embedded wordlist and IIS extension list

OUTPUT
      --format FORMAT         human or json (NDJSON events) (default human)
      --json                  shorthand for --format json
  -o, --output FILE           write results to FILE (same format, without colors)
      --no-color              disable ANSI colors
      --no-full-url           print bare resolved names instead of full URLs
  -q, --quiet                 only print findings
  -v, --verbose               show all scanning activity (requests, responses, checks, candidates, resolution)

UPDATE
  -U, --update                update the installed shortx binary to the latest release and exit

MISC
  -V, --version               print version and exit
  -h, --help                  show this help and exit

EXAMPLES
  shortx https://example.com/
  shortx -H "Cookie: session=abc" -k https://example.com/app/
  shortx -a https://example.com/ -a https://example.org/
  shortx -l targets.txt --json -o results.ndjson
  shortx -d https://example.com/
  shortx --update

Exit status: 0 on success (scan completed, or update succeeded), 1 on runtime
failure (for example no reachable targets), 2 on usage errors, 130 if
interrupted.

ShortX is intended for authorized security testing only.
`, version.String(), version.Author, int(scanner.DefaultTimeout/time.Second), scanner.DefaultRetries, scanner.DefaultConcurrency,
		scanner.DefaultChars, scanner.DefaultMaxDepth)
}
