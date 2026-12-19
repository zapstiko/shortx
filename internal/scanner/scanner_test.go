package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zapstiko/shortx/internal/iismock"
)

const testWordlist = `test.soap
secret.config
backupfiles
database_backup.bak
readmefile
redirect.aspx
mobile.aspx
`

type scanResult struct {
	summary    Summary
	targets    []TargetInfo
	detections []DetectionInfo
	findings   []Finding
	logs       []LogEntry
	mockReqs   int64
}

func runMockScan(t *testing.T, patched bool, mutate func(*Options)) scanResult {
	t.Helper()
	return runMockScanWith(t, patched, nil, mutate)
}

func runMockScanWith(t *testing.T, patched bool, setup func(*iismock.Server), mutate func(*Options)) scanResult {
	t.Helper()

	wl := filepath.Join(t.TempDir(), "extra.txt")
	if err := os.WriteFile(wl, []byte(testWordlist), 0o644); err != nil {
		t.Fatalf("write temp wordlist: %v", err)
	}

	mock := iismock.New(patched)
	if setup != nil {
		setup(mock)
	}
	srv := httptest.NewServer(mock)
	defer srv.Close()

	opts := Options{
		Concurrency:  16,
		Timeout:      5 * time.Second,
		Retries:      0,
		MaxDepth:     DefaultMaxDepth,
		Autocomplete: AutocompleteAuto,
		Wordlists:    []string{wl},
	}
	if mutate != nil {
		mutate(&opts)
	}

	var mu sync.Mutex
	var res scanResult
	events := Events{
		OnTarget: func(i TargetInfo) {
			mu.Lock()
			res.targets = append(res.targets, i)
			mu.Unlock()
		},
		OnDetection: func(i DetectionInfo) {
			mu.Lock()
			res.detections = append(res.detections, i)
			mu.Unlock()
		},
		OnFinding: func(f Finding) {
			mu.Lock()
			res.findings = append(res.findings, f)
			mu.Unlock()
		},
		OnLog: func(l LogEntry) {
			mu.Lock()
			res.logs = append(res.logs, l)
			mu.Unlock()
		},
	}

	s, err := New(opts, events)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	res.summary = s.Scan(context.Background(), []string{srv.URL})
	res.mockReqs = mock.RequestCount()
	return res
}

func findingsByName(fs []Finding) map[string]Finding {
	out := make(map[string]Finding, len(fs))
	for _, f := range fs {
		out[f.Name] = f
	}
	return out
}

type wantFinding struct {
	kind     string
	fullName string
	pattern  string
	dir      string
	partial  bool
	filePart string
	extPart  string
}

func checkFindings(t *testing.T, baseURL string, got []Finding, want map[string]wantFinding) {
	t.Helper()
	byName := findingsByName(got)
	if len(got) != len(want) {
		var names []string
		for _, f := range got {
			names = append(names, f.Name)
		}
		t.Fatalf("got %d findings %v, want %d", len(got), names, len(want))
	}
	for name, w := range want {
		f, ok := byName[name]
		if !ok {
			t.Errorf("missing finding %q", name)
			continue
		}
		if f.Kind != w.kind {
			t.Errorf("%s: kind = %q, want %q", name, f.Kind, w.kind)
		}
		if f.Pattern != w.pattern {
			t.Errorf("%s: pattern = %q, want %q", name, f.Pattern, w.pattern)
		}
		if f.Partial != w.partial {
			t.Errorf("%s: partial = %v, want %v", name, f.Partial, w.partial)
		}
		if f.Dir != w.dir {
			t.Errorf("%s: dir = %q, want %q", name, f.Dir, w.dir)
		}
		if f.FilePart != w.filePart || f.ExtPart != w.extPart {
			t.Errorf("%s: parts = %q/%q, want %q/%q", name, f.FilePart, f.ExtPart, w.filePart, w.extPart)
		}
		if !strings.HasPrefix(f.Name, f.FilePart+f.Tilde) {
			t.Errorf("%s: name does not start with %q + %q", name, f.FilePart, f.Tilde)
		}
		wantURL := baseURL + f.Dir + name
		if w.kind == KindDir {
			wantURL += "/"
		}
		if f.URL != wantURL {
			t.Errorf("%s: url = %q, want %q", name, f.URL, wantURL)
		}
		if w.fullName == "" {
			if f.Resolved {
				t.Errorf("%s: unexpectedly resolved to %q", name, f.FullName)
			}
			continue
		}
		if !f.Resolved || f.FullName != w.fullName {
			t.Errorf("%s: resolved = %v %q, want %q", name, f.Resolved, f.FullName, w.fullName)
			continue
		}
		wantFull := f.Dir + w.fullName
		if w.kind == KindDir {
			wantFull += "/"
		}
		if !strings.HasSuffix(f.FullURL, wantFull) {
			t.Errorf("%s: full url = %q, want suffix %q", name, f.FullURL, wantFull)
		}
	}
}

func fullExpectedFindings() map[string]wantFinding {
	return map[string]wantFinding{
		"WEB~1.CON":    {kind: KindFile, fullName: "web.config", pattern: "WEB~1.CON?", dir: "/", partial: true, filePart: "WEB", extPart: ".CON"},
		"DEFAUL~1.ASP": {kind: KindFile, fullName: "default.aspx", pattern: "DEFAUL?~1.ASP?", dir: "/", partial: true, filePart: "DEFAUL", extPart: ".ASP"},
		"GLOBAL~1.ASA": {kind: KindFile, fullName: "global.asax", pattern: "GLOBAL?~1.ASA?", dir: "/", partial: true, filePart: "GLOBAL", extPart: ".ASA"},
		"IISSTA~1.HTM": {kind: KindFile, fullName: "iisstart.html", pattern: "IISSTA?~1.HTM?", dir: "/", partial: true, filePart: "IISSTA", extPart: ".HTM"},
		"TEST~1.SOA":   {kind: KindFile, fullName: "test.soap", pattern: "TEST~1.SOA?", dir: "/", partial: true, filePart: "TEST", extPart: ".SOA"},
		"REDIRE~1.ASP": {kind: KindFile, fullName: "redirect.aspx", pattern: "REDIRE?~1.ASP?", dir: "/", partial: true, filePart: "REDIRE", extPart: ".ASP"},
		"MOBILE~1.ASP": {kind: KindFile, fullName: "mobile.aspx", pattern: "MOBILE?~1.ASP?", dir: "/", partial: true, filePart: "MOBILE", extPart: ".ASP"},
		"README~1":     {kind: KindFile, fullName: "readmefile", pattern: "README?~1", dir: "/", partial: true, filePart: "README", extPart: ""},
		"ADMINI~1":     {kind: KindDir, fullName: "administrator", pattern: "ADMINI?~1", dir: "/", partial: true, filePart: "ADMINI", extPart: ""},
		"SECRET~1.CON": {kind: KindFile, fullName: "secret.config", pattern: "SECRET?~1.CON?", dir: "/administrator/", partial: true, filePart: "SECRET", extPart: ".CON"},
		"BACKUP~1":     {kind: KindDir, fullName: "backupfiles", pattern: "BACKUP?~1", dir: "/administrator/", partial: true, filePart: "BACKUP", extPart: ""},
		"DATABA~1.BAK": {kind: KindFile, fullName: "database_backup.bak", pattern: "DATABA?~1.BAK?", dir: "/administrator/backupfiles/", partial: true, filePart: "DATABA", extPart: ".BAK"},
	}
}

func TestScanMockIIS(t *testing.T) {
	res := runMockScan(t, false, nil)

	var baseURL string
	if len(res.targets) != 1 {
		t.Fatalf("got %d target events, want 1", len(res.targets))
	}
	baseURL = strings.TrimSuffix(res.targets[0].URL, "/")
	if !res.targets[0].Reachable {
		t.Fatalf("target not reachable: %+v", res.targets[0])
	}
	if got := res.targets[0].Server; got != "Microsoft-IIS/10.0" {
		t.Errorf("server = %q, want Microsoft-IIS/10.0", got)
	}

	sum := res.summary
	if sum.Targets != 1 || sum.Reachable != 1 || sum.Vulnerable != 1 {
		t.Errorf("summary targets/reachable/vulnerable = %d/%d/%d, want 1/1/1", sum.Targets, sum.Reachable, sum.Vulnerable)
	}
	if sum.Findings != 12 || sum.Files != 10 || sum.Dirs != 2 || sum.Resolved != 12 {
		t.Errorf("summary findings/files/dirs/resolved = %d/%d/%d/%d, want 12/10/2/12", sum.Findings, sum.Files, sum.Dirs, sum.Resolved)
	}
	if sum.Errors != 0 {
		t.Errorf("summary errors = %d, want 0", sum.Errors)
	}
	if sum.Requests != res.mockReqs {
		t.Errorf("summary requests = %d, server saw %d", sum.Requests, res.mockReqs)
	}
	if sum.DurationMs < 0 {
		t.Errorf("negative duration: %d", sum.DurationMs)
	}

	if len(res.detections) != 3 {
		t.Fatalf("got %d detections, want 3 (root + 2 subdirectories)", len(res.detections))
	}
	det := res.detections[0]
	if !det.Vulnerable || det.Method != "OPTIONS" || det.Suffix != "/" {
		t.Errorf("unexpected detection: %+v", det)
	}
	if len(det.Tildes) != 1 || det.Tildes[0] != "~1" {
		t.Errorf("tildes = %v, want [~1]", det.Tildes)
	}
	if det.StatusPos != 200 || det.StatusNeg != 404 {
		t.Errorf("markers pos/neg = %d/%d, want 200/404", det.StatusPos, det.StatusNeg)
	}
	if !strings.ContainsRune(det.FileChars["~1"], 'W') || !strings.ContainsRune(det.FileChars["~1"], 'D') {
		t.Errorf("file charset %q missing expected characters", det.FileChars["~1"])
	}
	if !strings.ContainsRune(det.ExtChars["~1"], 'A') || !strings.ContainsRune(det.ExtChars["~1"], 'C') {
		t.Errorf("ext charset %q missing expected characters", det.ExtChars["~1"])
	}
	if det.FileChars["~1"] == "" || det.ExtChars["~1"] == "" {
		t.Errorf("empty character sets: %+v", det)
	}

	checkFindings(t, baseURL, res.findings, fullExpectedFindings())

	// Nested findings must live under the resolved directory paths and carry
	// full URLs pointing at the long directory names.
	byName := findingsByName(res.findings)
	if got, want := byName["DATABA~1.BAK"].FullURL, baseURL+"/administrator/backupfiles/database_backup.bak"; got != want {
		t.Errorf("nested full url = %q, want %q", got, want)
	}
	if got, want := byName["ADMINI~1"].URL, baseURL+"/ADMINI~1/"; got != want {
		t.Errorf("directory short url = %q, want %q", got, want)
	}
	if got, want := byName["ADMINI~1"].FullURL, baseURL+"/administrator/"; got != want {
		t.Errorf("directory full url = %q, want %q", got, want)
	}
}

func TestScanNoRecurse(t *testing.T) {
	res := runMockScan(t, false, func(o *Options) { o.NoRecurse = true })
	sum := res.summary
	if sum.Findings != 9 || sum.Files != 8 || sum.Dirs != 1 || sum.Resolved != 9 {
		t.Errorf("summary findings/files/dirs/resolved = %d/%d/%d/%d, want 9/8/1/9", sum.Findings, sum.Files, sum.Dirs, sum.Resolved)
	}
	if len(res.detections) != 1 {
		t.Errorf("got %d detections, want 1", len(res.detections))
	}
	want := map[string]wantFinding{}
	for name, w := range fullExpectedFindings() {
		if w.dir == "/" {
			want[name] = w
		}
	}
	baseURL := strings.TrimSuffix(res.targets[0].URL, "/")
	checkFindings(t, baseURL, res.findings, want)
}

func TestScanDepthLimit(t *testing.T) {
	res := runMockScan(t, false, func(o *Options) { o.MaxDepth = 1 })
	sum := res.summary
	if sum.Findings != 11 || sum.Files != 9 || sum.Dirs != 2 || sum.Resolved != 11 {
		t.Errorf("summary findings/files/dirs/resolved = %d/%d/%d/%d, want 11/9/2/11", sum.Findings, sum.Files, sum.Dirs, sum.Resolved)
	}
	if len(res.detections) != 2 {
		t.Errorf("got %d detections, want 2", len(res.detections))
	}
}

func TestScanDetectOnly(t *testing.T) {
	res := runMockScan(t, false, func(o *Options) { o.DetectOnly = true })
	sum := res.summary
	if sum.Vulnerable != 1 || sum.Findings != 0 || sum.Files != 0 || sum.Dirs != 0 {
		t.Errorf("summary = %+v, want vulnerable=1 and no findings", sum)
	}
	if len(res.findings) != 0 {
		t.Errorf("got %d findings in detect-only mode", len(res.findings))
	}
	if len(res.detections) != 1 || !res.detections[0].Vulnerable {
		t.Errorf("unexpected detections: %+v", res.detections)
	}
	if res.detections[0].FileChars["~1"] == "" {
		t.Errorf("detect-only should still report character sets")
	}
}

func TestScanNotVulnerable(t *testing.T) {
	res := runMockScan(t, true, nil)
	sum := res.summary
	if sum.Reachable != 1 || sum.Vulnerable != 0 || sum.Findings != 0 {
		t.Errorf("summary = %+v, want reachable=1, vulnerable=0, findings=0", sum)
	}
	if len(res.detections) != 1 {
		t.Fatalf("got %d detections, want 1", len(res.detections))
	}
	d := res.detections[0]
	if d.Vulnerable || d.Error != "" {
		t.Errorf("unexpected detection on patched server: %+v", d)
	}
	if sum.Requests != res.mockReqs {
		t.Errorf("summary requests = %d, server saw %d", sum.Requests, res.mockReqs)
	}
}

func TestScanAutocompleteNoneStillRecurses(t *testing.T) {
	res := runMockScan(t, false, func(o *Options) { o.Autocomplete = AutocompleteNone })
	sum := res.summary
	if sum.Findings != 12 || sum.Files != 10 || sum.Dirs != 2 || sum.Resolved != 0 {
		t.Errorf("summary findings/files/dirs/resolved = %d/%d/%d/%d, want 12/10/2/0", sum.Findings, sum.Files, sum.Dirs, sum.Resolved)
	}
	byName := findingsByName(res.findings)
	// Without autocomplete, directories are recursed by their short names.
	if got := byName["ADMINI~1"].Dir; got != "/" {
		t.Errorf("ADMINI~1 dir = %q, want /", got)
	}
	if got := byName["BACKUP~1"].Dir; got != "/ADMINI~1/" {
		t.Errorf("BACKUP~1 dir = %q, want /ADMINI~1/", got)
	}
	if got := byName["SECRET~1.CON"].Dir; got != "/ADMINI~1/" {
		t.Errorf("SECRET~1.CON dir = %q, want /ADMINI~1/", got)
	}
	if got := byName["DATABA~1.BAK"].Dir; got != "/ADMINI~1/BACKUP~1/" {
		t.Errorf("DATABA~1.BAK dir = %q, want /ADMINI~1/BACKUP~1/", got)
	}
	for _, f := range res.findings {
		if f.Resolved || f.FullName != "" || f.FullURL != "" {
			t.Errorf("unexpected resolution without autocomplete: %+v", f)
		}
		// Partial markers must still be present.
		if !strings.Contains(f.Pattern, "?") {
			t.Errorf("%s: expected partial pattern, got %q", f.Name, f.Pattern)
		}
	}
}

func TestScanAutocompleteNoneNoRecurse(t *testing.T) {
	res := runMockScan(t, false, func(o *Options) {
		o.Autocomplete = AutocompleteNone
		o.NoRecurse = true
	})
	if res.summary.Findings != 9 || res.summary.Resolved != 0 {
		t.Errorf("summary findings/resolved = %d/%d, want 9/0", res.summary.Findings, res.summary.Resolved)
	}
}

func TestScanAutocompleteStatus(t *testing.T) {
	res := runMockScan(t, false, func(o *Options) { o.Autocomplete = AutocompleteStatus })
	baseURL := strings.TrimSuffix(res.targets[0].URL, "/")
	checkFindings(t, baseURL, res.findings, fullExpectedFindings())
	if res.summary.Resolved != 12 {
		t.Errorf("resolved = %d, want 12", res.summary.Resolved)
	}
}

func TestScanForcedEmptySuffix(t *testing.T) {
	empty := ""
	res := runMockScan(t, false, func(o *Options) { o.Suffix = &empty })
	if len(res.detections) == 0 || res.detections[0].Suffix != "" || !res.detections[0].Vulnerable {
		t.Fatalf("expected detection with empty suffix, got %+v", res.detections)
	}
	baseURL := strings.TrimSuffix(res.targets[0].URL, "/")
	checkFindings(t, baseURL, res.findings, fullExpectedFindings())
}

func TestScanThoroughPatience(t *testing.T) {
	res := runMockScan(t, false, func(o *Options) { o.Patience = 1 })
	if res.summary.Findings != 12 || res.summary.Vulnerable != 1 {
		t.Errorf("summary = %+v, want 12 findings on a vulnerable target", res.summary)
	}
}

func TestScanExtensionMixingBuiltinOnly(t *testing.T) {
	// Without any custom wordlist, filename stems from the built-in wordlist
	// combined with the built-in IIS extension list resolve names whose exact
	// long filename is not in the wordlist.
	mock := iismock.New(false)
	srv := httptest.NewServer(mock)
	defer srv.Close()

	var mu sync.Mutex
	var findings []Finding
	events := Events{OnFinding: func(f Finding) {
		mu.Lock()
		findings = append(findings, f)
		mu.Unlock()
	}}
	s, err := New(Options{
		Concurrency:  16,
		Timeout:      5 * time.Second,
		Retries:      0,
		MaxDepth:     DefaultMaxDepth,
		Autocomplete: AutocompleteAuto,
	}, events)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	sum := s.Scan(context.Background(), []string{srv.URL})
	if sum.Findings != 12 || sum.Resolved != 11 {
		t.Errorf("summary findings/resolved = %d/%d, want 12/11 (all but the extension-less README)", sum.Findings, sum.Resolved)
	}
	byName := findingsByName(findings)
	for name, want := range map[string]string{
		"TEST~1.SOA":   "test.soap",
		"REDIRE~1.ASP": "redirect.aspx",
		"MOBILE~1.ASP": "mobile.aspx",
		"SECRET~1.CON": "secret.config",
		"DATABA~1.BAK": "database_backup.bak",
	} {
		f, ok := byName[name]
		if !ok {
			t.Errorf("missing finding %q", name)
			continue
		}
		if !f.Resolved || f.FullName != want {
			t.Errorf("%s: resolved=%v fullname=%q, want %q via extension mixing", name, f.Resolved, f.FullName, want)
		}
	}
	if f := byName["README~1"]; f.Resolved {
		t.Errorf("README~1 unexpectedly resolved to %q (no extension to mix)", f.FullName)
	}
}

func TestScanAutocompleteOracleRejected(t *testing.T) {
	// "_" is rejected with 400 everywhere: detection switches to the status
	// oracle and all fixture names still resolve.
	res := runMockScanWith(t, false, func(m *iismock.Server) { m.MethodOracleMode = 1 }, nil)
	if res.summary.Findings != 12 || res.summary.Resolved != 12 {
		t.Errorf("oracle mode 1: summary = %+v, want 12 findings / 12 resolved", res.summary)
	}
}

func TestScanAutocompleteAutoFallback(t *testing.T) {
	// "_" returns 405 only for the site root: auto mode starts with the method
	// oracle, which confirms no candidates, then falls back to the status
	// oracle and still resolves every fixture name.
	res := runMockScanWith(t, false, func(m *iismock.Server) { m.MethodOracleMode = 2 }, nil)
	if res.summary.Findings != 12 || res.summary.Resolved != 12 {
		t.Errorf("oracle mode 2 auto: summary = %+v, want 12 findings / 12 resolved", res.summary)
	}

	// Forcing the method oracle disables the fallback, so nothing resolves.
	res = runMockScanWith(t, false, func(m *iismock.Server) { m.MethodOracleMode = 2 }, func(o *Options) {
		o.Autocomplete = AutocompleteMethod
	})
	if res.summary.Findings != 12 || res.summary.Resolved != 0 {
		t.Errorf("oracle mode 2 forced method: summary = %+v, want 12 findings / 0 resolved", res.summary)
	}
}

func TestScanForcedMethod(t *testing.T) {
	res := runMockScan(t, false, func(o *Options) { o.Method = "GET" })
	if len(res.detections) == 0 || res.detections[0].Method != "GET" {
		t.Fatalf("expected GET detection, got %+v", res.detections)
	}
	if res.summary.Findings != 12 {
		t.Errorf("findings = %d, want 12", res.summary.Findings)
	}
}

func TestScanUnreachableTarget(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	target := srv.URL
	srv.Close()

	var done Summary
	var targetInfo TargetInfo
	var det DetectionInfo
	events := Events{
		OnTarget:    func(i TargetInfo) { targetInfo = i },
		OnDetection: func(i DetectionInfo) { det = i },
		OnDone:      func(s Summary) { done = s },
	}
	s, err := New(Options{Timeout: time.Second, Retries: 0}, events)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	sum := s.Scan(context.Background(), []string{target})
	if sum.Targets != 1 || sum.Reachable != 0 || sum.Vulnerable != 0 {
		t.Errorf("summary = %+v, want 1 target, 0 reachable, 0 vulnerable", sum)
	}
	if targetInfo.Reachable || targetInfo.Error == "" {
		t.Errorf("expected unreachable target with error, got %+v", targetInfo)
	}
	if det.Error == "" || det.Vulnerable {
		t.Errorf("expected detection error, got %+v", det)
	}
	if done.Targets != 1 {
		t.Errorf("OnDone summary = %+v", done)
	}
}

func TestScanInvalidAndValidTargets(t *testing.T) {
	// A malformed target must be skipped without aborting the scan.
	var targets []TargetInfo
	events := Events{OnTarget: func(i TargetInfo) { targets = append(targets, i) }}
	s, err := New(Options{Timeout: time.Second, Retries: 0}, events)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	sum := s.Scan(context.Background(), []string{"ftp://example.com/", "   "})
	if sum.Targets != 2 || sum.Reachable != 0 {
		t.Errorf("summary = %+v, want targets=2 reachable=0", sum)
	}
	if len(targets) != 2 || targets[0].Error == "" || targets[1].Error == "" {
		t.Errorf("expected error target events, got %+v", targets)
	}
}

func TestScanContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, err := New(Options{Timeout: time.Second, Retries: 0}, Events{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	sum := s.Scan(ctx, []string{"http://127.0.0.1:1/"})
	if sum.Reachable != 0 || sum.Findings != 0 {
		t.Errorf("cancelled scan produced results: %+v", sum)
	}
}
