package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/zapstiko/shortx/internal/iismock"
	"github.com/zapstiko/shortx/internal/scanner"
	"github.com/zapstiko/shortx/internal/updater"
	"github.com/zapstiko/shortx/internal/version"
)

const cliTestWordlist = "test.soap\nsecret.config\ndatabase_backup.bak\nreadmefile\nredirect.aspx\nmobile.aspx\n"

func writeExtraWordlist(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "extra.txt")
	if err := os.WriteFile(p, []byte(cliTestWordlist), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errBuf bytes.Buffer
	code = Run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func startMock(t *testing.T, patched bool) (*iismock.Server, string) {
	t.Helper()
	mock := iismock.New(patched)
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)
	return mock, srv.URL
}

func TestParseArgs(t *testing.T) {
	c := defaultConfig()
	pos, err := parseArgs([]string{
		"-kn", "-c7", "--timeout=30", "-H", "A: 1", "--header=B: 2",
		"-a", "http://one.example/", "--add-url=http://two.example/",
		"-l", "list1.txt", "--list=list2.txt", "-r", "status",
		"-w", "a.txt", "-w=b.txt", "--suffix=", "--json", "-vv", "-d", "-U",
		"--", "-not-a-flag", "http://example.com/",
	}, flagDefs(&c))
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if len(pos) != 2 || pos[0] != "-not-a-flag" || pos[1] != "http://example.com/" {
		t.Errorf("positional = %v", pos)
	}
	if !c.insecure || !c.noRecurse || !c.detectOnly || !c.update {
		t.Errorf("grouped bool flags not applied: %+v", c)
	}
	if c.concurrency != 7 || c.timeout != 30 {
		t.Errorf("int flags: concurrency=%d timeout=%d", c.concurrency, c.timeout)
	}
	if len(c.headers) != 2 || c.headers[0] != "A: 1" || c.headers[1] != "B: 2" {
		t.Errorf("headers = %v", c.headers)
	}
	if len(c.wordlists) != 2 || c.wordlists[0] != "a.txt" || c.wordlists[1] != "b.txt" {
		t.Errorf("wordlists = %v", c.wordlists)
	}
	if c.suffix == nil || *c.suffix != "" {
		t.Errorf("suffix = %v, want pointer to empty string", c.suffix)
	}
	if !c.jsonOut {
		t.Error("--json not set")
	}
	if c.verbose != 2 {
		t.Errorf("verbose = %d, want 2", c.verbose)
	}
	if len(c.addURLs) != 2 || c.addURLs[0] != "http://one.example/" || c.addURLs[1] != "http://two.example/" {
		t.Errorf("addURLs = %v", c.addURLs)
	}
	if len(c.listFiles) != 2 || c.listFiles[0] != "list1.txt" || c.listFiles[1] != "list2.txt" {
		t.Errorf("listFiles = %v", c.listFiles)
	}
	if c.autocomplete != "status" {
		t.Errorf("autocomplete = %q, want status (from -r)", c.autocomplete)
	}

	// Explicit boolean values.
	c2 := defaultConfig()
	if _, err := parseArgs([]string{"--insecure=false", "--json=1", "--detect-only=true", "--suffix", "/"}, flagDefs(&c2)); err != nil {
		t.Fatalf("parseArgs bools: %v", err)
	}
	if c2.insecure || !c2.jsonOut || !c2.detectOnly || c2.suffix == nil || *c2.suffix != "/" {
		t.Errorf("unexpected parse result: %+v", c2)
	}
}

func TestParseArgsOptionalAutocompleteValue(t *testing.T) {
	// --autocomplete followed by a URL: the URL stays positional and the mode
	// defaults to auto.
	c := defaultConfig()
	pos, err := parseArgs([]string{"--autocomplete", "https://example.com/"}, flagDefs(&c))
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if c.autocomplete != "auto" || len(pos) != 1 || pos[0] != "https://example.com/" {
		t.Errorf("--autocomplete URL: autocomplete=%q pos=%v", c.autocomplete, pos)
	}

	// -r followed by another flag.
	c = defaultConfig()
	pos, err = parseArgs([]string{"-r", "-d", "http://example.com/"}, flagDefs(&c))
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if c.autocomplete != "auto" || !c.detectOnly || len(pos) != 1 || pos[0] != "http://example.com/" {
		t.Errorf("-r -d URL: autocomplete=%q detectOnly=%v pos=%v", c.autocomplete, c.detectOnly, pos)
	}

	// No following token at all.
	c = defaultConfig()
	pos, err = parseArgs([]string{"--autocomplete"}, flagDefs(&c))
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if c.autocomplete != "auto" || len(pos) != 0 {
		t.Errorf("--autocomplete alone: autocomplete=%q pos=%v", c.autocomplete, pos)
	}

	// Explicit known modes are still consumed, in every spelling.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-r", "method", "http://example.com/"}, "method"},
		{[]string{"--autocomplete", "status", "http://example.com/"}, "status"},
		{[]string{"--autocomplete=none", "http://example.com/"}, "none"},
		{[]string{"-r=auto"}, "auto"},
		{[]string{"-rstatus"}, "status"},
	} {
		c = defaultConfig()
		pos, err = parseArgs(tc.args, flagDefs(&c))
		if err != nil {
			t.Errorf("%v: %v", tc.args, err)
			continue
		}
		if c.autocomplete != tc.want {
			t.Errorf("%v: autocomplete = %q, want %q", tc.args, c.autocomplete, tc.want)
		}
		if len(tc.args) > 0 && tc.args[0] == "http://example.com/" {
			t.Errorf("unexpected positional")
		}
	}
	// URL-like tokens after -r are left positional.
	for _, tok := range []string{"10.0.0.5", "target.example", "@targets.txt", "localhost:8080"} {
		c = defaultConfig()
		pos, err = parseArgs([]string{"-r", tok}, flagDefs(&c))
		if err != nil || c.autocomplete != "auto" || len(pos) != 1 || pos[0] != tok {
			t.Errorf("-r %s: err=%v autocomplete=%q pos=%v", tok, err, c.autocomplete, pos)
		}
	}
	// Unknown non-URL words are consumed as the mode so validation can reject them.
	c = defaultConfig()
	if _, err := parseArgs([]string{"-r", "weird"}, flagDefs(&c)); err != nil {
		t.Errorf("parseArgs(-r weird): %v", err)
	}
	if c.autocomplete != "weird" {
		t.Errorf("autocomplete = %q, want weird (to be rejected by validation)", c.autocomplete)
	}
}

func TestParseArgsTorFlags(t *testing.T) {
	c := defaultConfig()
	pos, err := parseArgs([]string{"--tor", "--tor-proxy", "127.0.0.1:9150", "http://example.com/"}, flagDefs(&c))
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if !c.tor || c.torProxy == nil || *c.torProxy != "127.0.0.1:9150" || len(pos) != 1 || pos[0] != "http://example.com/" {
		t.Errorf("--tor parse: tor=%v torProxy=%v pos=%v", c.tor, c.torProxy, pos)
	}

	c = defaultConfig()
	if _, err := parseArgs([]string{"--tor-proxy=127.0.0.1:9150"}, flagDefs(&c)); err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if c.torProxy == nil || *c.torProxy != "127.0.0.1:9150" {
		t.Errorf("--tor-proxy= parse: torProxy=%v", c.torProxy)
	}
}

func TestParseArgsErrors(t *testing.T) {
	cases := [][]string{
		{"--bogus"},
		{"-z"},
		{"--url"},
		{"-c"},
		{"-c", "abc"},
		{"--insecure=maybe"},
		{"--timeout="},
		{"-a"},
		{"-l"},
		{"--add-url"},
		{"--list"},
	}
	for _, args := range cases {
		c := defaultConfig()
		if _, err := parseArgs(args, flagDefs(&c)); err == nil {
			t.Errorf("parseArgs(%v): expected error", args)
		}
	}
}

func TestCLIHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-V"}} {
		code, out, _ := runCLI(args...)
		if code != 0 || strings.TrimSpace(out) != version.String() {
			t.Errorf("%v: code=%d out=%q", args, code, out)
		}
	}

	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}, {"help", "anything"}} {
		code, out, _ := runCLI(args...)
		if code != 0 || !strings.Contains(out, "USAGE") || !strings.Contains(out, "DETECTION AND ENUMERATION") ||
			!strings.Contains(out, "--detect-only") || !strings.Contains(out, "shortx [flags] <url|@file>...") ||
			!strings.Contains(out, "by Abu Raihan Biswas (@zapstiko)") ||
			!strings.Contains(out, "-a, --add-url URL") || !strings.Contains(out, "-l, --list FILE") ||
			!strings.Contains(out, "-r, --autocomplete [MODE]") || !strings.Contains(out, "--no-full-url") ||
			!strings.Contains(out, "--tor") || !strings.Contains(out, "--tor-proxy") {
			t.Errorf("%v: code=%d", args, code)
		}
		if strings.Contains(out, "COMMANDS") {
			t.Errorf("%v: help should not advertise subcommands:\n%s", args, out)
		}
	}

	code, out, _ := runCLI("--no-color", "-v", "-h")
	if code != 0 || !strings.Contains(out, "EXAMPLES") {
		t.Errorf("-h after flags: code=%d out=%q", code, out)
	}

	code, _, errOut := runCLI()
	if code != 2 || !strings.Contains(errOut, "USAGE") {
		t.Errorf("no args: code=%d stderr=%q", code, errOut)
	}
}

func TestCLIRemovedSubcommands(t *testing.T) {
	_, base := startMock(t, false)
	for _, sub := range []string{"scan", "detect", "check"} {
		code, out, errOut := runCLI(sub, base)
		if code != 2 {
			t.Errorf("%s: exit code = %d, want 2", sub, code)
		}
		if !strings.Contains(errOut, "subcommand has been removed") {
			t.Errorf("%s: stderr = %q, want removal notice", sub, errOut)
		}
		if out != "" {
			t.Errorf("%s: unexpected stdout %q", sub, out)
		}
	}
	code, out, errOut := runCLI("update")
	if code != 2 || !strings.Contains(errOut, "shortx --update") || out != "" {
		t.Errorf("update word: code=%d out=%q stderr=%q", code, out, errOut)
	}
}

func TestCLIUpdateFlag(t *testing.T) {
	orig := updateFunc
	t.Cleanup(func() { updateFunc = orig })

	var calls int
	var got updater.Options
	updateFunc = func(ctx context.Context, opts updater.Options) (updater.Result, error) {
		calls++
		got = opts
		fmt.Fprintln(opts.Stdout, "[update] stub: updated to v9.9.9")
		return updater.Result{Updated: true, From: version.Version, To: "v9.9.9"}, nil
	}

	// -U works without any target URL and passes the version and proxy through.
	code, out, errOut := runCLI("-U", "--proxy", "http://127.0.0.1:8080")
	if code != 0 {
		t.Fatalf("-U: exit code = %d, stderr=%q", code, errOut)
	}
	if calls != 1 {
		t.Errorf("update calls = %d, want 1", calls)
	}
	if got.CurrentVersion != version.Version {
		t.Errorf("CurrentVersion = %q, want %q", got.CurrentVersion, version.Version)
	}
	if got.ProxyURL != "http://127.0.0.1:8080" {
		t.Errorf("ProxyURL = %q, want http://127.0.0.1:8080", got.ProxyURL)
	}
	if got.Stdout == nil {
		t.Error("Stdout was not wired to the updater")
	}
	if !strings.Contains(out, "[update] stub: updated") {
		t.Errorf("stdout = %q, want updater output", out)
	}
	if strings.Contains(out, "USAGE") {
		t.Errorf("update mode should not print scan help: %s", out)
	}

	// A scheme-less proxy value (as shown by Burp: "127.0.0.1:8080") is normalized.
	code, _, errOut = runCLI("-U", "--proxy", "127.0.0.1:8080")
	if code != 0 || errOut != "" || calls != 2 {
		t.Errorf("scheme-less proxy: code=%d stderr=%q calls=%d", code, errOut, calls)
	}
	if got.ProxyURL != "http://127.0.0.1:8080" {
		t.Errorf("ProxyURL = %q, want normalized http://127.0.0.1:8080", got.ProxyURL)
	}

	// --tor enables Tor via the default or a custom SOCKS5 endpoint.
	code, _, errOut = runCLI("-U", "--tor", "--tor-proxy", "127.0.0.1:9150")
	if code != 0 || errOut != "" || calls != 3 {
		t.Errorf("--tor update: code=%d stderr=%q calls=%d", code, errOut, calls)
	}
	if got.ProxyURL != "socks5://127.0.0.1:9150" {
		t.Errorf("--tor ProxyURL = %q, want socks5://127.0.0.1:9150", got.ProxyURL)
	}
	code, _, errOut = runCLI("-U", "--tor")
	if code != 0 || errOut != "" || calls != 4 || got.ProxyURL != "socks5://127.0.0.1:9050" {
		t.Errorf("--tor default: code=%d stderr=%q calls=%d proxy=%q", code, errOut, calls, got.ProxyURL)
	}

	// --update is equivalent.
	code, _, errOut = runCLI("--update")
	if code != 0 || errOut != "" || calls != 5 {
		t.Errorf("--update: code=%d stderr=%q calls=%d", code, errOut, calls)
	}

	// Updater errors become exit code 1 with a helpful hint.
	updateFunc = func(ctx context.Context, opts updater.Options) (updater.Result, error) {
		return updater.Result{}, errors.New("network down")
	}
	code, _, errOut = runCLI("--update")
	if code != 1 {
		t.Errorf("failed update: exit code = %d, want 1", code)
	}
	for _, want := range []string{"update failed: network down", "sudo"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("failed update stderr = %q, want substring %q", errOut, want)
		}
	}

	// Help advertises the option.
	code, out, _ = runCLI("--help")
	if code != 0 || !strings.Contains(out, "--update") || !strings.Contains(out, "-U") {
		t.Errorf("help does not document --update")
	}
}

func TestCLIHumanScan(t *testing.T) {
	_, base := startMock(t, false)
	wl := writeExtraWordlist(t)

	code, out, errOut := runCLI(base, "-w", wl, "--no-color", "-c", "8")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q", errOut)
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("unexpected ANSI escape sequences in non-TTY output")
	}

	for _, want := range []string{
		"███████╗██╗  ██╗ ██████╗ ██████╗ ████████╗██╗  ██╗",
		"╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝",
		"ShortX v" + version.Version + " · IIS 8.3 short filename enumeration",
		"by Abu Raihan Biswas (@zapstiko) · for authorized testing only",
		"[FILE] /WEB~1.CON?  ->  " + base + "/web.config",
		"[DIR]  /ADMINI?~1/  ->  " + base + "/administrator/",
		"[*] Target",
		"Microsoft-IIS/10.0",
		"[+] Vulnerable",
		"method=OPTIONS",
		"suffix=/",
		"tildes=~1",
		"match=200 nomatch=404",
		"[FILE] /WEB~1.CON?",
		"web.config",
		"[FILE] /DEFAUL?~1.ASP?",
		"default.aspx",
		"[DIR]  /ADMINI?~1/",
		"administrator/",
		"[*] Scanning /administrator/backupfiles/",
		"/administrator/backupfiles/DATABA?~1.BAK?",
		"database_backup.bak",
		"Finished in",
		"targets=1 vulnerable=1 findings=12 (files=10 dirs=2 resolved=12) requests=",
		"errors=0",
		base + "/administrator/secret.config",
		base + "/administrator/backupfiles/database_backup.bak",
		base + "/global.asax",
		"  [FOUND] [FILE] /WEB~1.CON?  ->  " + base + "/web.config",
		"  [FOUND] [DIR]  /ADMINI?~1/  ->  " + base + "/administrator/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n--- output ---\n%s", want, out)
		}
	}

	if got := strings.Count(out, "  [FOUND] [FILE] "); got != 10 {
		t.Errorf("FOUND FILE finding lines = %d, want 10", got)
	}
	if got := strings.Count(out, "  [FOUND] [DIR]  "); got != 2 {
		t.Errorf("FOUND DIR finding lines = %d, want 2", got)
	}
	if strings.Contains(out, "[CANDIDATE]") {
		t.Errorf("all findings are resolved with the extra wordlist; no candidate lines expected:\n%s", out)
	}
	// Human output keeps the clean v1.1.0 format: no extra summary counters.
	for _, unwanted := range []string{"[SENSITIVE]", "[!] Sensitive", "[!] Interesting", "Sensitive findings", "sensitive=", "alerts=", "skipped="} {
		if strings.Contains(out, unwanted) {
			t.Errorf("human output should not contain %q:\n%s", unwanted, out)
		}
	}
}

func TestCLIFullURLDefault(t *testing.T) {
	_, base := startMock(t, false)
	wl := writeExtraWordlist(t)

	// Full URLs are shown by default, without -F/--full-url. Quiet mode prints
	// only confirmed findings.
	code, out, errOut := runCLI(base, "-w", wl, "-q", "--no-color")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	fl := findingLines(out)
	if len(fl) != 12 || len(nonEmptyLines(out)) != 12 {
		t.Fatalf("quiet output = %d finding lines, %d total; want 12/12:\n%s", len(fl), len(nonEmptyLines(out)), out)
	}
	for _, ln := range fl {
		if !strings.Contains(ln, "  ->  "+base+"/") {
			t.Errorf("default finding line should show the resolved full URL: %q", ln)
		}
		if !strings.HasPrefix(ln, "  [FOUND] ") {
			t.Errorf("resolved finding line missing [FOUND] indicator: %q", ln)
		}
	}
	for _, want := range []string{
		"->  " + base + "/administrator/",
		"->  " + base + "/web.config",
		"->  " + base + "/default.aspx",
		"->  " + base + "/administrator/backupfiles/",
		"->  " + base + "/administrator/backupfiles/database_backup.bak",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("default output missing %q:\n%s", want, out)
		}
	}
	// -F/--full-url is still accepted (compatibility) and behaves the same.
	// Finding order is nondeterministic because requests run concurrently, so
	// compare sorted line sets.
	sortedLines := func(s string) string {
		ls := nonEmptyLines(s)
		sort.Strings(ls)
		return strings.Join(ls, "\n")
	}
	for _, flag := range []string{"-F", "--full-url"} {
		code, out2, _ := runCLI(base, "-w", wl, "-q", flag, "--no-color")
		if code != 0 || sortedLines(out2) != sortedLines(out) {
			t.Errorf("%s: output differs from default full-URL output (code=%d)", flag, code)
		}
	}

	// --no-full-url restores bare resolved names on finding lines.
	code, out, _ = runCLI(base, "-w", wl, "-q", "--no-full-url", "--no-color")
	if code != 0 {
		t.Fatalf("--no-full-url: exit code = %d", code)
	}
	fl = findingLines(out)
	if len(fl) != 12 {
		t.Fatalf("--no-full-url: %d finding lines, want 12", len(fl))
	}
	for _, ln := range fl {
		if strings.Contains(ln, "http://") {
			t.Errorf("--no-full-url finding line should not contain a URL: %q", ln)
		}
		if !strings.HasPrefix(ln, "  [FOUND] ") {
			t.Errorf("--no-full-url resolved line missing [FOUND] indicator: %q", ln)
		}
	}
	for _, want := range []string{"->  web.config", "->  administrator/", "->  database_backup.bak"} {
		if !strings.Contains(out, want) {
			t.Errorf("--no-full-url output missing %q:\n%s", want, out)
		}
	}
}

func TestCLIResolvedOnlyByDefault(t *testing.T) {
	_, base := startMock(t, false)

	// With the built-in wordlist 11 of the 12 mock findings resolve; README~1
	// stays unresolved. Default human output shows only confirmed [FOUND] lines.
	code, out, errOut := runCLI(base, "--no-color")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	fl := findingLines(out)
	if len(fl) != 11 {
		t.Fatalf("default finding lines = %d, want 11 resolved only:\n%s", len(fl), out)
	}
	for _, ln := range fl {
		if !strings.HasPrefix(ln, "  [FOUND] ") {
			t.Errorf("default finding line missing [FOUND]: %q", ln)
		}
	}
	for _, unwanted := range []string{"[CANDIDATE]", "README?~1", "[trace]", "[debug]"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("default output should not contain %q:\n%s", unwanted, out)
		}
	}
	if !strings.Contains(out, "findings=12 (files=10 dirs=2 resolved=11)") {
		t.Errorf("summary should still report all findings/resolved counts:\n%s", out)
	}
	for _, want := range []string{
		"->  " + base + "/web.config",
		"->  " + base + "/administrator/backupfiles/database_backup.bak",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("default output missing %q:\n%s", want, out)
		}
	}

	// Quiet default mode prints only confirmed [FOUND] lines.
	code, out, _ = runCLI(base, "--no-color", "-q")
	if code != 0 {
		t.Fatalf("quiet exit code = %d", code)
	}
	ql := nonEmptyLines(out)
	if len(ql) != 11 {
		t.Fatalf("quiet default lines = %d, want 11 confirmed findings:\n%s", len(ql), out)
	}
	for _, ln := range ql {
		if !strings.HasPrefix(ln, "  [FOUND] ") {
			t.Errorf("quiet default line = %q, want [FOUND]", ln)
		}
	}

	// JSON output still reports every finding, including unresolved ones.
	code, out, _ = runCLI(base, "--json")
	if code != 0 {
		t.Fatalf("json exit code = %d", code)
	}
	if got := strings.Count(out, `"type":"finding"`); got != 12 {
		t.Errorf("JSON finding events = %d, want 12 (unresolved included)", got)
	}
}

func TestCLIVerboseActivity(t *testing.T) {
	_, base := startMock(t, false)

	code, out, errOut := runCLI(base, "--no-color", "-v")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	// Confirmed findings carry [FOUND]; the unresolved README~1 candidate now
	// appears as [CANDIDATE].
	if got := strings.Count(out, "  [FOUND] "); got != 11 {
		t.Errorf("[FOUND] lines = %d, want 11", got)
	}
	if got := strings.Count(out, "  [CANDIDATE] "); got != 1 {
		t.Errorf("[CANDIDATE] lines = %d, want 1", got)
	}
	if !strings.Contains(out, "  [CANDIDATE] [FILE] /README?~1") {
		t.Errorf("verbose output missing unresolved candidate line:\n%s", out)
	}
	for _, want := range []string{
		"[trace] > GET " + base + "/.aspx",
		"[trace] < 404 GET " + base + "/.aspx",
		"[trace] > OPTIONS " + base + "/*~1*/",
		"[trace] < 200 OPTIONS " + base + "/*~1*/",
		"baseline OPTIONS suffix=\"/\" -> HTTP 404",
		"non-existent tilde control ~0 OPTIONS",
		"non-existent prefix control",
		"tilde check OPTIONS ~1 matched: HTTP 200 vs baseline 404 [CONFIRMED: differs from non-existent controls",
		"tilde check OPTIONS ~2",
		"[REJECTED:",
		"discovered short name candidate WEB~1.CON (file)",
		"resolving README against ",
		"long-name candidate ",
		"exists=",
		"[CONFIRMED:",
		"unresolved candidate README~1 (no long-name match)",
		"confirmed WEB~1.CON -> web.config",
		"file chars:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("verbose output missing %q", want)
		}
	}

	// -vv remains accepted and shows the same complete activity stream.
	code, out2, errOut := runCLI(base, "--no-color", "-vv")
	if code != 0 {
		t.Fatalf("-vv exit code = %d, stderr=%q", code, errOut)
	}
	for _, want := range []string{"[trace] > GET " + base + "/.aspx", "  [CANDIDATE] [FILE] /README?~1", "  [FOUND] "} {
		if !strings.Contains(out2, want) {
			t.Errorf("-vv output missing %q", want)
		}
	}
}

func TestCLIJSON(t *testing.T) {
	mock, base := startMock(t, false)
	wl := writeExtraWordlist(t)
	target := base + "/"

	code, out, errOut := runCLI(base, "-w", wl, "--json")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("unexpected ANSI escape in JSON output")
	}

	lines := nonEmptyLines(out)
	counts := map[string]int{}
	var targetEv struct {
		Type string `json:"type"`
		scanner.TargetInfo
	}
	var webFinding struct {
		Type string `json:"type"`
		scanner.Finding
	}
	var summaryEv struct {
		Type string `json:"type"`
		scanner.Summary
	}
	foundWeb := false
	for _, ln := range lines {
		var probe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(ln), &probe); err != nil {
			t.Fatalf("invalid JSON line %q: %v", ln, err)
		}
		counts[probe.Type]++
		switch probe.Type {
		case "target":
			if err := json.Unmarshal([]byte(ln), &targetEv); err != nil {
				t.Fatalf("target event: %v", err)
			}
			if !strings.Contains(ln, `"probe_status":404`) || strings.Contains(ln, `"status":`) {
				t.Errorf("target event should report probe_status, got %s", ln)
			}
		case "finding":
			var f struct {
				Type string `json:"type"`
				scanner.Finding
			}
			if err := json.Unmarshal([]byte(ln), &f); err != nil {
				t.Fatalf("finding event: %v", err)
			}
			if f.Name == "WEB~1.CON" {
				webFinding = f
				foundWeb = true
			}
		case "summary":
			if err := json.Unmarshal([]byte(ln), &summaryEv); err != nil {
				t.Fatalf("summary event: %v", err)
			}
		}
	}

	if counts["target"] != 1 || counts["detection"] != 3 || counts["finding"] != 12 || counts["summary"] != 1 {
		t.Errorf("event counts = %v, want target=1 detection=3 finding=12 summary=1", counts)
	}
	if !foundWeb {
		t.Fatal("WEB~1.CON finding event not emitted")
	}
	wantFinding := scanner.Finding{
		Target:         target,
		URL:            target + "WEB~1.CON",
		Dir:            "/",
		Name:           "WEB~1.CON",
		Pattern:        "WEB~1.CON?",
		Kind:           "file",
		Partial:        true,
		Tilde:          "~1",
		FilePart:       "WEB",
		ExtPart:        ".CON",
		Resolved:       true,
		FullName:       "web.config",
		FullURL:        target + "web.config",
		Classification: scanner.VerdictConfirmed,
	}
	if webFinding.Finding != wantFinding {
		t.Errorf("WEB~1.CON finding =\n%+v\nwant\n%+v", webFinding.Finding, wantFinding)
	}
	if targetEv.Type != "target" || targetEv.URL != target || !targetEv.Reachable || targetEv.Server != "Microsoft-IIS/10.0" {
		t.Errorf("target event = %+v", targetEv)
	}
	if targetEv.Status != 404 {
		t.Errorf("target probe status = %d, want 404", targetEv.Status)
	}

	sum := summaryEv.Summary
	if sum.Targets != 1 || sum.Reachable != 1 || sum.Vulnerable != 1 || sum.Skipped != 0 || sum.Findings != 12 ||
		sum.Files != 10 || sum.Dirs != 2 || sum.Resolved != 12 || sum.Errors != 0 {
		t.Errorf("summary = %+v", sum)
	}
	if sum.Requests != mock.RequestCount() {
		t.Errorf("summary requests = %d, mock saw %d", sum.Requests, mock.RequestCount())
	}
}

func TestCLIJSONQuietOutputFile(t *testing.T) {
	_, base := startMock(t, false)
	wl := writeExtraWordlist(t)
	outFile := filepath.Join(t.TempDir(), "results.ndjson")

	code, out, errOut := runCLI(base, "-w", wl, "--json", "-q", "-o", outFile)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	lines := nonEmptyLines(out)
	if len(lines) != 12 {
		t.Fatalf("quiet JSON lines = %d, want 12 findings:\n%s", len(lines), out)
	}
	typeCounts := map[string]int{}
	for _, ln := range lines {
		var probe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(ln), &probe); err != nil {
			t.Errorf("invalid JSON event %q (err=%v)", ln, err)
			continue
		}
		typeCounts[probe.Type]++
	}
	if typeCounts["finding"] != 12 || len(typeCounts) != 1 {
		t.Errorf("quiet JSON event types = %v, want finding=12 only", typeCounts)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	if string(data) != out {
		t.Errorf("output file does not match stdout:\nfile=%q\nstdout=%q", string(data), out)
	}
}

func TestCLIHumanOutputFile(t *testing.T) {
	_, base := startMock(t, false)
	wl := writeExtraWordlist(t)
	outFile := filepath.Join(t.TempDir(), "results.txt")

	code, out, _ := runCLI(base, "-w", wl, "--no-color", "-o", outFile)
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	if string(data) != out {
		t.Errorf("human output file differs from stdout")
	}
}

func TestCLIDetectOnlyFlag(t *testing.T) {
	_, base := startMock(t, false)

	for _, flag := range []string{"-d", "--detect-only"} {
		code, out, errOut := runCLI(base, flag, "--no-color")
		if code != 0 {
			t.Fatalf("%s: exit code = %d, stderr=%q", flag, code, errOut)
		}
		for _, want := range []string{"[+] Vulnerable", "method=OPTIONS", "findings=0", "vulnerable=1"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: output missing %q:\n%s", flag, want, out)
			}
		}
		if strings.Contains(out, "[FILE]") || strings.Contains(out, "[DIR]") {
			t.Errorf("%s: detect-only must not enumerate findings:\n%s", flag, out)
		}
	}
}

func TestCLIPatchedTarget(t *testing.T) {
	_, base := startMock(t, true)

	code, out, errOut := runCLI(base, "--no-color", "-w", writeExtraWordlist(t))
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	for _, want := range []string{"[-] Not vulnerable (no 8.3 short names found or 8.3 name creation is disabled)", "targets=1 vulnerable=0 findings=0"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "[+] Vulnerable") || strings.Contains(out, "[FILE]") {
		t.Errorf("patched target produced findings:\n%s", out)
	}
}

func TestCLITargetFile(t *testing.T) {
	_, base := startMock(t, false)
	wl := writeExtraWordlist(t)
	listFile := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(listFile, []byte("# targets\n\n"+base+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI("@"+listFile, "-w", wl, "-q")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	if fl := findingLines(out); len(fl) != 12 {
		t.Errorf("finding lines from @file target = %d, want 12:\n%s", len(fl), out)
	}
}

func TestCLIExtensionMixingBuiltinOnly(t *testing.T) {
	_, base := startMock(t, false)

	// No -w wordlist: built-in stems mixed with built-in IIS extensions still
	// resolve names like TEST~1.SOA -> test.soap.
	code, out, errOut := runCLI(base, "--json")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	lines := nonEmptyLines(out)
	var sum struct {
		Type string `json:"type"`
		scanner.Summary
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &sum); err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.Findings != 12 || sum.Resolved != 11 {
		t.Errorf("summary findings/resolved = %d/%d, want 12/11", sum.Findings, sum.Resolved)
	}
	for _, want := range []string{
		`"name":"TEST~1.SOA"`,
		`"fullname":"test.soap"`,
		`"fullname":"redirect.aspx"`,
		`"fullname":"mobile.aspx"`,
		`"fullname":"secret.config"`,
		`"fullname":"database_backup.bak"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("JSON output missing %q", want)
		}
	}
}

func TestCLIAutocompleteOptionalMode(t *testing.T) {
	_, base := startMock(t, false)
	wl := writeExtraWordlist(t)

	// --autocomplete <url> (mode omitted → auto) still resolves full names.
	code, out, errOut := runCLI("--autocomplete", base, "-w", wl, "--json")
	if code != 0 {
		t.Fatalf("--autocomplete URL: exit code = %d, stderr=%q", code, errOut)
	}
	lines := nonEmptyLines(out)
	var sum struct {
		Type string `json:"type"`
		scanner.Summary
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &sum); err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.Targets != 1 || sum.Resolved != 12 {
		t.Errorf("--autocomplete URL summary = %+v, want 1 target / 12 resolved", sum.Summary)
	}

	// -r followed by a flag then the target also works.
	code, out, errOut = runCLI("-r", "-q", base, "-w", wl)
	if code != 0 {
		t.Fatalf("-r -q URL: exit code = %d, stderr=%q", code, errOut)
	}
	if got := len(findingLines(out)); got != 12 {
		t.Errorf("-r -q URL: finding lines = %d, want 12", got)
	}
	if !strings.Contains(out, "web.config") {
		t.Errorf("-r -q URL: expected resolved full names in output")
	}
}

func TestCLIAddURLAndListFlags(t *testing.T) {
	_, base := startMock(t, false)
	wl := writeExtraWordlist(t)
	listFile := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(listFile, []byte("# targets\n\n"+base+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	listFile2 := filepath.Join(t.TempDir(), "more.txt")
	if err := os.WriteFile(listFile2, []byte(base+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	type summaryEv struct {
		Type string `json:"type"`
		scanner.Summary
	}
	lastSummary := func(t *testing.T, out string) scanner.Summary {
		t.Helper()
		lines := nonEmptyLines(out)
		var sum summaryEv
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &sum); err != nil {
			t.Fatalf("summary: %v", err)
		}
		return sum.Summary
	}

	// -a / --add-url are repeatable aliases for -u.
	code, out, errOut := runCLI("-a", base, "--add-url", base, "-w", wl, "--json")
	if code != 0 {
		t.Fatalf("-a: exit code = %d, stderr=%q", code, errOut)
	}
	sum := lastSummary(t, out)
	if sum.Targets != 2 || sum.Reachable != 2 || sum.Vulnerable != 2 || sum.Findings != 24 {
		t.Errorf("-a twice summary = %+v", sum)
	}

	// -l / --list load targets from files (comments and blank lines ignored).
	code, out, errOut = runCLI("-l", listFile, "-w", wl, "-q")
	if code != 0 {
		t.Fatalf("-l: exit code = %d, stderr=%q", code, errOut)
	}
	if got := len(findingLines(out)); got != 12 {
		t.Errorf("-l findings = %d, want 12", got)
	}

	code, out, errOut = runCLI("--list", listFile, "--list", listFile2, "-w", wl, "--json")
	if code != 0 {
		t.Fatalf("--list twice: exit code = %d, stderr=%q", code, errOut)
	}
	sum = lastSummary(t, out)
	if sum.Targets != 2 || sum.Findings != 24 {
		t.Errorf("--list twice summary = %+v", sum)
	}

	// -a, -l and positional targets can be combined.
	code, out, errOut = runCLI("-a", base, "-l", listFile, base, "-w", wl, "--json")
	if code != 0 {
		t.Fatalf("combined: exit code = %d, stderr=%q", code, errOut)
	}
	sum = lastSummary(t, out)
	if sum.Targets != 3 || sum.Findings != 36 {
		t.Errorf("combined summary = %+v, want 3 targets and 36 findings", sum)
	}

	// Missing or empty list files are usage errors.
	code, _, errOut = runCLI("-l", filepath.Join(t.TempDir(), "missing.txt"))
	if code != 2 || !strings.Contains(errOut, "read target list") {
		t.Errorf("-l missing file: code=%d stderr=%q", code, errOut)
	}
	empty := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(empty, []byte("# only comments\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI("-l", empty)
	if code != 2 || !strings.Contains(errOut, "no target URLs provided") {
		t.Errorf("-l empty file: code=%d stderr=%q", code, errOut)
	}

	// -a used to mean --autocomplete; it now adds a target URL instead.
	// "none" is treated as a target host, not as an autocomplete mode.
	code, _, _ = runCLI("-a", "none", "-t", "1", "--retries", "0")
	if code != 1 { // unreachable host "none" -> runtime failure, not a usage error
		t.Errorf("-a none: exit code = %d, want 1 (treated as target)", code)
	}
}

func TestCLIProxyWithoutScheme(t *testing.T) {
	_, proxyURL := startMock(t, false)
	proxy := strings.TrimPrefix(proxyURL, "http://") // e.g. 127.0.0.1:PORT, as Burp displays it
	wl := writeExtraWordlist(t)

	// The target host is unresolvable: requests can only succeed through the
	// proxy (the mock server itself, which accepts absolute-form requests).
	code, out, errOut := runCLI("http://target.invalid/", "--proxy", proxy, "-w", wl, "--json")
	if code != 0 {
		t.Fatalf("--proxy host:port: exit code = %d, stderr=%q", code, errOut)
	}
	lines := nonEmptyLines(out)
	var sum struct {
		Type string `json:"type"`
		scanner.Summary
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &sum); err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.Targets != 1 || sum.Reachable != 1 || sum.Vulnerable != 1 || sum.Findings != 12 || sum.Resolved != 12 {
		t.Errorf("--proxy host:port summary = %+v, want reachable vulnerable with 12 findings/resolved", sum.Summary)
	}

	// Short flag, explicit scheme, detect-only.
	for _, proxyArg := range []string{proxy, "http://" + proxy} {
		code, out, errOut = runCLI("-x", proxyArg, "-d", "--no-color", "http://target.invalid/")
		if code != 0 || !strings.Contains(out, "[+] Vulnerable") {
			t.Errorf("-x %s: code=%d stderr=%q out=%q", proxyArg, code, errOut, out)
		}
	}

	// Invalid proxy values are still rejected as usage errors.
	for _, bad := range []string{"not a url", "ftp://127.0.0.1:21", "http://"} {
		code, _, errOut = runCLI("--proxy", bad, "-d", "http://target.invalid/")
		if code != 2 || !strings.Contains(errOut, "invalid proxy URL") {
			t.Errorf("--proxy %q: code=%d stderr=%q, want usage error", bad, code, errOut)
		}
	}
}

func TestCLIMultipleURLsViaFlag(t *testing.T) {
	_, patched := startMock(t, true)
	_, base := startMock(t, false)
	wl := writeExtraWordlist(t)

	code, out, _ := runCLI("-u", patched, "-u", base, "-w", wl, "--json")
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	var summary struct {
		Type string `json:"type"`
		scanner.Summary
	}
	lines := nonEmptyLines(out)
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &summary); err != nil {
		t.Fatalf("summary: %v", err)
	}
	if summary.Targets != 2 || summary.Reachable != 2 || summary.Vulnerable != 1 || summary.Findings != 12 {
		t.Errorf("summary = %+v", summary.Summary)
	}
}

func TestCLIUnreachable(t *testing.T) {
	mock := iismock.New(false)
	srv := httptest.NewServer(mock)
	target := srv.URL
	srv.Close()

	code, out, errOut := runCLI(target, "--no-color", "-t", "1", "--retries", "0")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "unreachable") {
		t.Errorf("output missing unreachable notice:\n%s", out)
	}
	if !strings.Contains(out, "vulnerable=0 findings=0") {
		t.Errorf("output missing summary:\n%s", out)
	}
}

func TestCLIUsageErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--no-color"}, "no target URLs provided"},
		{[]string{"--bogus"}, "unknown flag"},
		{[]string{"http://example.com/", "--format", "xml"}, "invalid --format"},
		{[]string{"http://example.com/", "-c", "0"}, "--concurrency"},
		{[]string{"http://example.com/", "-t", "0"}, "--timeout"},
		{[]string{"http://example.com/", "--retries", "99"}, "--retries"},
		{[]string{"http://example.com/", "-p", "5"}, "--patience"},
		{[]string{"http://example.com/", "-r", "weird"}, "invalid --autocomplete"},
		{[]string{"http://example.com/", "--autocomplete", "weird"}, "invalid --autocomplete"},
		{[]string{"http://example.com/", "--depth", "99"}, "--depth"},
		{[]string{"http://example.com/", "--chars", ".*?"}, "invalid --chars"},
		{[]string{"http://example.com/", "--auth", "nocolon"}, "invalid basic auth"},
		{[]string{"@" + filepath.Join(t.TempDir(), "missing.txt")}, "read target list"},
		{[]string{"http://example.com/", "-w", "/no/such/wordlist.txt"}, "read wordlist"},
	}
	for _, tc := range cases {
		code, _, errOut := runCLI(tc.args...)
		if code != 2 {
			t.Errorf("runCLI(%v) exit code = %d, want 2 (stderr=%q)", tc.args, code, errOut)
		}
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("runCLI(%v) stderr = %q, want substring %q", tc.args, errOut, tc.want)
		}
	}
}

func TestStyledPattern(t *testing.T) {
	ansiRE := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	col, plain := styledPattern("DEFAUL?~1.ASP?", style{on: true})
	if plain != "DEFAUL?~1.ASP?" {
		t.Errorf("plain = %q", plain)
	}
	if !strings.Contains(col, "\x1b[") {
		t.Errorf("colored output has no ANSI codes: %q", col)
	}
	if got := ansiRE.ReplaceAllString(col, ""); got != plain {
		t.Errorf("stripped colored output = %q, want %q", got, plain)
	}
	col, plain = styledPattern("WEB~1.CON?", style{on: false})
	if col != plain || plain != "WEB~1.CON?" {
		t.Errorf("style off: col=%q plain=%q", col, plain)
	}
}

// startSOCKS5Proxy starts a minimal no-auth SOCKS5 CONNECT proxy for tests
// (used as a stand-in for Tor).
func startSOCKS5Proxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSOCKS5(c)
		}
	}()
	return ln.Addr().String()
}

func serveSOCKS5(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 300)

	// Greeting: VER, NMETHODS, METHODS → no-auth accepted.
	if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, buf[:int(buf[1])]); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	// Request: VER, CMD=CONNECT, RSV, ATYP + address + port.
	if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[0] != 5 || buf[1] != 1 {
		return
	}
	var host string
	switch buf[3] {
	case 1: // IPv4
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 3: // domain name
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		l := int(buf[0])
		if _, err := io.ReadFull(c, buf[:l]); err != nil {
			return
		}
		host = string(buf[:l])
	case 4: // IPv6
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])

	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func TestCLITorFlags(t *testing.T) {
	_, base := startMock(t, false)
	socksAddr := startSOCKS5Proxy(t)

	// --tor --tor-proxy routes scanning through the SOCKS5 proxy.
	code, out, errOut := runCLI(base, "--tor", "--tor-proxy", socksAddr, "--json")
	if code != 0 {
		t.Fatalf("--tor: exit code = %d, stderr=%q", code, errOut)
	}
	lines := nonEmptyLines(out)
	var sum struct {
		Type string `json:"type"`
		scanner.Summary
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &sum); err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.Targets != 1 || sum.Vulnerable != 1 || sum.Findings != 12 || sum.Resolved != 11 || sum.Skipped != 0 {
		t.Errorf("--tor summary = %+v", sum.Summary)
	}

	// --tor-proxy alone implies --tor. Quiet default output lists only the 11
	// resolved [FOUND] findings.
	code, out, errOut = runCLI(base, "--tor-proxy", socksAddr, "-q", "--no-color")
	if code != 0 || len(findingLines(out)) != 11 {
		t.Errorf("--tor-proxy alone: code=%d stderr=%q finding lines=%d, want 11", code, errOut, len(findingLines(out)))
	}

	// --proxy and --tor cannot be combined.
	code, _, errOut = runCLI(base, "--proxy", "http://127.0.0.1:8080", "--tor")
	if code != 2 || !strings.Contains(errOut, "--proxy and --tor cannot be used together") {
		t.Errorf("--proxy + --tor: code=%d stderr=%q", code, errOut)
	}

	// A dead Tor endpoint produces an actionable hint, no retry delay.
	code, out, errOut = runCLI(base, "--tor", "--tor-proxy", "127.0.0.1:1", "-t", "1", "--retries", "0", "--no-color")
	if code != 1 || !strings.Contains(out, "SOCKS5/Tor proxy") {
		t.Errorf("dead tor proxy: code=%d out=%q stderr=%q", code, out, errOut)
	}
}

func TestCLIInconclusiveTarget(t *testing.T) {
	// A server that returns the exact same page for every request (SPA/soft
	// 404) must be reported as INCONCLUSIVE with the detection limitation, not
	// as vulnerable and without any findings.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>same page for every request</body></html>"))
	}))
	defer srv.Close()

	code, out, errOut := runCLI(srv.URL, "--no-color", "-t", "3", "--retries", "0")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	for _, want := range []string{
		"[?] INCONCLUSIVE",
		"identical responses for all requests",
		"detection limitation",
		"targets=1 vulnerable=0 findings=0",
		"inconclusive=1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"[+] Vulnerable", "[FOUND]", "[CANDIDATE]", "[FILE]"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("inconclusive target output should not contain %q:\n%s", unwanted, out)
		}
	}

	// JSON output reports the classified detection and inconclusive summary.
	code, jout, errOut := runCLI(srv.URL, "--json", "-t", "3", "--retries", "0")
	if code != 0 {
		t.Fatalf("json exit code = %d, stderr=%q", code, errOut)
	}
	if !strings.Contains(jout, `"type":"detection"`) || !strings.Contains(jout, `"classification":"INCONCLUSIVE"`) ||
		!strings.Contains(jout, `"reason":"server returned identical responses`) {
		t.Errorf("JSON output missing INCONCLUSIVE detection classification:\n%s", jout)
	}
	if !strings.Contains(jout, `"inconclusive":1`) || strings.Contains(jout, `"type":"finding"`) {
		t.Errorf("JSON output should report inconclusive=1 and no findings:\n%s", jout)
	}
}

func TestCLIFollowsHTTPSRedirect(t *testing.T) {
	target := httptest.NewUnstartedServer(iismock.New(false))
	target.StartTLS()
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.RequestURI(), http.StatusMovedPermanently)
	}))
	defer redirector.Close()

	code, out, errOut := runCLI(redirector.URL, "-k", "--no-color")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, errOut)
	}
	for _, want := range []string{
		"[*] Target   " + redirector.URL + "/",
		"[+] Vulnerable",
		"method=OPTIONS",
		"match=200 nomatch=404",
		"targets=1 vulnerable=1 findings=12 (files=10 dirs=2 resolved=11) requests=",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Target redirects to") {
		t.Errorf("silently followed redirect should not add a line (v1.1.0 output format):\n%s", out)
	}
	if fl := findingLines(out); len(fl) != 11 {
		t.Errorf("finding lines = %d, want 11 resolved [FOUND] lines after following the HTTPS redirect:\n%s", len(fl), out)
	}
	if strings.Contains(out, "[CANDIDATE]") {
		t.Errorf("default output should not show unresolved candidates:\n%s", out)
	}
	if !strings.Contains(out, target.URL+"/web.config") {
		t.Errorf("expected findings on the upgraded https URL:\n%s", out)
	}
}

func findingLines(out string) []string {
	var res []string
	for _, ln := range nonEmptyLines(out) {
		if strings.HasPrefix(ln, "  [FOUND] ") || strings.HasPrefix(ln, "  [CANDIDATE] ") {
			res = append(res, ln)
		}
	}
	return res
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if strings.TrimSpace(ln) != "" {
			out = append(out, ln)
		}
	}
	return out
}
