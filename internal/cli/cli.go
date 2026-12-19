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
	"github.com/zapstiko/shortx/internal/version"
)

// config holds all parsed command line values.
type config struct {
	urls         []string
	headers      []string
	cookie       string
	userAgent    string
	auth         string
	proxy        string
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
	}
}

// Run executes the ShortX CLI and returns the process exit code:
// 0 on success, 1 on runtime failure, 2 on usage or configuration errors and
// 130 when interrupted.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printGeneralHelp(stderr)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		return runHelp(args[1:], stdout, stderr)
	case "version", "--version", "-V":
		fmt.Fprintln(stdout, version.String())
		return 0
	case "scan":
		return runScan("scan", args[1:], stdout, stderr)
	case "detect", "check":
		return runScan("detect", args[1:], stdout, stderr)
	default:
		// Shorthand: `shortx <url>` (or `shortx -flags <url>`) runs scan.
		return runScan("scan", args, stdout, stderr)
	}
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printGeneralHelp(stdout)
		return 0
	}
	switch args[0] {
	case "scan":
		printScanHelp(stdout)
	case "detect", "check":
		printDetectHelp(stdout)
	case "help", "version":
		printGeneralHelp(stdout)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", args[0])
		printGeneralHelp(stderr)
		return 2
	}
	return 0
}

func usageError(stderr io.Writer, cmd, format string, args ...any) int {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(stderr, "error: %s\n\nRun `shortx help %s` for usage.\n", msg, cmd)
	return 2
}

func runScan(cmd string, args []string, stdout, stderr io.Writer) int {
	cfg := defaultConfig()
	positional, err := parseArgs(args, flagDefs(&cfg))
	if err != nil {
		return usageError(stderr, cmd, "%v", err)
	}
	if cfg.help {
		if cmd == "detect" {
			printDetectHelp(stdout)
		} else {
			printScanHelp(stdout)
		}
		return 0
	}
	if cfg.version {
		fmt.Fprintln(stdout, version.String())
		return 0
	}

	if cfg.jsonOut {
		cfg.format = "json"
	}
	cfg.format = strings.ToLower(strings.TrimSpace(cfg.format))
	if cfg.format != "human" && cfg.format != "json" {
		return usageError(stderr, cmd, "invalid --format %q (want human or json)", cfg.format)
	}
	cfg.autocomplete = strings.ToLower(strings.TrimSpace(cfg.autocomplete))
	switch cfg.autocomplete {
	case scanner.AutocompleteAuto, scanner.AutocompleteMethod, scanner.AutocompleteStatus, scanner.AutocompleteNone:
	default:
		return usageError(stderr, cmd, "invalid --autocomplete %q (want auto, method, status or none)", cfg.autocomplete)
	}
	switch {
	case cfg.concurrency < 1 || cfg.concurrency > 500:
		return usageError(stderr, cmd, "--concurrency must be between 1 and 500")
	case cfg.timeout < 1 || cfg.timeout > 3600:
		return usageError(stderr, cmd, "--timeout must be between 1 and 3600 seconds")
	case cfg.retries < 0 || cfg.retries > 20:
		return usageError(stderr, cmd, "--retries must be between 0 and 20")
	case cfg.patience < 0 || cfg.patience > 1:
		return usageError(stderr, cmd, "--patience must be 0 (quick) or 1 (thorough)")
	case cfg.depth < 0 || cfg.depth > 32:
		return usageError(stderr, cmd, "--depth must be between 0 and 32")
	}
	if cfg.depth == 0 {
		cfg.noRecurse = true
	}

	// Collect targets from --url flags, positional arguments and @files.
	rawTargets := append([]string{}, cfg.urls...)
	rawTargets = append(rawTargets, positional...)
	var targets []string
	for _, t := range rawTargets {
		if strings.HasPrefix(t, "@") {
			lines, err := readTargetFile(strings.TrimPrefix(t, "@"))
			if err != nil {
				return usageError(stderr, cmd, "%v", err)
			}
			targets = append(targets, lines...)
			continue
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		return usageError(stderr, cmd, "no target URLs provided")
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
		DetectOnly:        cmd == "detect",
	}

	s, err := scanner.New(opts, rep.events())
	if err != nil {
		_ = rep.Close()
		return usageError(stderr, cmd, "%v", err)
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

func flagDefs(c *config) []*flagDef {
	return []*flagDef{
		// Targets and HTTP options.
		{long: "url", short: "u", arg: "URL", usage: "target URL (repeatable; positional arguments also accepted)", set: sliceFlag(&c.urls)},
		{long: "header", short: "H", arg: "HEADER", usage: "extra request header, e.g. \"Host: example.com\" (repeatable)", set: sliceFlag(&c.headers)},
		{long: "cookie", short: "b", arg: "STRING", usage: "raw Cookie header value", set: stringFlag(&c.cookie)},
		{long: "user-agent", short: "A", arg: "STRING", usage: "User-Agent header", set: stringFlag(&c.userAgent)},
		{long: "auth", arg: "USER:PASS", usage: "HTTP Basic authentication credentials", set: stringFlag(&c.auth)},
		{long: "proxy", short: "x", arg: "URL", usage: "proxy URL (http, https or socks5)", set: stringFlag(&c.proxy)},
		{long: "insecure", short: "k", usage: "do not verify TLS certificates", set: boolFlag(&c.insecure)},
		{long: "timeout", short: "t", arg: "SECONDS", usage: "per-request timeout", set: intFlag(&c.timeout)},
		{long: "retries", arg: "N", usage: "retries for failed requests", set: intFlag(&c.retries)},
		{long: "concurrency", short: "c", arg: "N", usage: "maximum concurrent HTTP requests", set: intFlag(&c.concurrency)},

		// Detection and enumeration.
		{long: "patience", short: "p", arg: "LEVEL", usage: "detection thoroughness: 0 = quick, 1 = thorough", set: intFlag(&c.patience)},
		{long: "method", arg: "METHOD", usage: "force the HTTP method used for wildcard probes", set: stringFlag(&c.method)},
		{long: "suffix", arg: "SUFFIX", usage: "force the suffix appended to wildcard probes (\"\" is valid)", set: optionalStringFlag(&c.suffix)},
		{long: "chars", arg: "CHARS", usage: "filename characters to enumerate", set: stringFlag(&c.chars)},
		{long: "ext-chars", arg: "CHARS", usage: "extension characters to enumerate", set: stringFlag(&c.extChars)},
		{long: "no-recurse", short: "n", usage: "do not scan discovered directories", set: boolFlag(&c.noRecurse)},
		{long: "depth", arg: "N", usage: "maximum directory recursion depth (0 = root only)", set: intFlag(&c.depth)},

		// Long-name resolution.
		{long: "autocomplete", short: "a", arg: "MODE", usage: "long-name resolution: auto, method, status or none", set: stringFlag(&c.autocomplete)},
		{long: "wordlist", short: "w", arg: "FILE", usage: "extra wordlist of candidate long names (repeatable)", set: sliceFlag(&c.wordlists)},
		{long: "no-builtin-wordlist", usage: "disable the embedded wordlist", set: boolFlag(&c.noBuiltin)},
		{long: "full-url", short: "F", usage: "print resolved full URLs instead of bare names", set: boolFlag(&c.fullURL)},

		// Output.
		{long: "format", arg: "FORMAT", usage: "output format: human or json (NDJSON events)", set: stringFlag(&c.format)},
		{long: "json", usage: "shorthand for --format json", set: boolFlag(&c.jsonOut)},
		{long: "output", short: "o", arg: "FILE", usage: "write results to FILE (matching --format, without colors)", set: stringFlag(&c.output)},
		{long: "no-color", usage: "disable ANSI colors", set: boolFlag(&c.noColor)},
		{long: "quiet", short: "q", usage: "only print findings", set: boolFlag(&c.quiet)},
		{long: "verbose", short: "v", usage: "show debug information (-vv adds per-request tracing)", set: countFlag(&c.verbose)},

		// Misc.
		{long: "version", short: "V", usage: "print version and exit", set: boolFlag(&c.version)},
		{long: "help", short: "h", usage: "show this help and exit", set: boolFlag(&c.help)},
	}
}

func printGeneralHelp(w io.Writer) {
	fmt.Fprintf(w, `%s — IIS 8.3 short filename enumeration

USAGE
  shortx scan   [flags] <url|@file>...
  shortx detect [flags] <url|@file>...
  shortx help [command]
  shortx version

  "shortx <url>" is shorthand for "shortx scan <url>". Targets may be URLs or
  host names (https:// is assumed when no scheme is given). Arguments starting
  with @ are files containing one target per line.

COMMANDS
  scan      Detect the tilde flaw, enumerate 8.3 short names, resolve long names
  detect    Only check whether targets expose 8.3 short names
  help      Show help for a command
  version   Print version information

EXAMPLES
  shortx scan https://example.com/
  shortx scan -H "Cookie: session=abc" -k https://example.com/app/
  shortx scan @targets.txt --format json -o results.ndjson
  shortx detect https://example.com/

Run 'shortx help scan' for all scan options.

ShortX is intended for authorized security testing only.
`, version.String())
}

func printScanHelp(w io.Writer) {
	fmt.Fprintf(w, `%s — detect and enumerate IIS 8.3 short names

USAGE
  shortx scan [flags] <url|@file>...

TARGETS AND HTTP
  -u, --url URL               target URL (repeatable; positional arguments also accepted)
  -H, --header "Name: Value"  extra request header (repeatable)
  -b, --cookie STRING         raw Cookie header value
  -A, --user-agent STRING     User-Agent header (default: a recent desktop Chrome UA)
      --auth USER:PASS        HTTP Basic authentication credentials
  -x, --proxy URL             proxy URL (http, https or socks5)
  -k, --insecure              do not verify TLS certificates
  -t, --timeout SECONDS       per-request timeout (default %d)
      --retries N             retries for failed requests (default %d)
  -c, --concurrency N         maximum concurrent HTTP requests (default %d)

DETECTION AND ENUMERATION
  -p, --patience LEVEL        detection thoroughness: 0 = quick, 1 = thorough (default 0)
      --method METHOD         force the HTTP method used for wildcard probes
      --suffix SUFFIX         force the suffix appended to wildcard probes ("" is valid)
      --chars CHARS           filename characters to enumerate
                              (default: %s)
      --ext-chars CHARS       extension characters to enumerate (default: same as --chars)
  -n, --no-recurse            do not scan discovered directories
      --depth N               maximum directory recursion depth (default %d; 0 = root only)

LONG-NAME RESOLUTION
  -a, --autocomplete MODE     auto, method, status or none (default auto)
  -w, --wordlist FILE         extra wordlist of candidate long names (repeatable)
      --no-builtin-wordlist   disable the embedded wordlist
  -F, --full-url              print resolved full URLs instead of bare names

OUTPUT
      --format FORMAT         human or json (NDJSON events) (default human)
      --json                  shorthand for --format json
  -o, --output FILE           write results to FILE (same format, without colors)
      --no-color              disable ANSI colors
  -q, --quiet                 only print findings
  -v, --verbose               show debug information (-vv adds per-request tracing)

MISC
  -V, --version               print version and exit
  -h, --help                  show this help and exit

ShortX is intended for authorized security testing only.
`, version.String(), int(scanner.DefaultTimeout/time.Second), scanner.DefaultRetries, scanner.DefaultConcurrency,
		scanner.DefaultChars, scanner.DefaultMaxDepth)
}

func printDetectHelp(w io.Writer) {
	fmt.Fprintf(w, `%s — check whether targets expose IIS 8.3 short names

USAGE
  shortx detect [flags] <url|@file>...

The detect command accepts the same flags as scan (see 'shortx help scan') but
stops after vulnerability detection: no short names are enumerated.

Exit status is 0 when the scan completed (vulnerable or not), 1 on runtime
failure (for example no reachable targets) and 2 on usage errors.

ShortX is intended for authorized security testing only.
`, version.String())
}
