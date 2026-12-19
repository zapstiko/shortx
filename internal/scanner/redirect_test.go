package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zapstiko/shortx/internal/iismock"
)

func TestRedirectBase(t *testing.T) {
	cases := []struct {
		base, loc, want string
		ok              bool
	}{
		{"http://example.com/", "https://example.com/.aspx", "https://example.com/", true},
		{"http://example.com/", "https://example.com/", "https://example.com/", true},
		{"http://example.com/app/", "https://example.com/app/.aspx", "https://example.com/app/", true},
		{"http://example.com/app/", "https://example.com/app/", "https://example.com/app/", true},
		{"http://example.com/", "https://other.example/.aspx", "https://other.example/", true},
		{"http://example.com/", "/login", "", false},
		{"http://example.com/", "https://example.com/login", "", false},
		{"http://example.com/", "ftp://example.com/", "", false},
		{"http://example.com/", "", "", false},
		{"https://example.com/", "https://example.com/.aspx", "", false}, // same base
	}
	for _, tc := range cases {
		got, ok := redirectBase(tc.base, tc.loc)
		if got != tc.want || ok != tc.ok {
			t.Errorf("redirectBase(%q,%q) = %q,%v want %q,%v", tc.base, tc.loc, got, ok, tc.want, tc.ok)
		}
	}
}

func TestIsCanonicalRedirect(t *testing.T) {
	cases := []struct {
		name string
		res  *httpResult
		url  string
		want bool
	}{
		{"scheme upgrade", &httpResult{Status: 301, Location: "https://h/a*~1*/"}, "http://h/a*~1*/", true},
		{"slash add", &httpResult{Status: 301, Location: "http://h/app*~1*/"}, "http://h/app*~1*", true},
		{"real shortname redirect", &httpResult{Status: 301, Location: "http://h/WEB~1/"}, "http://h/web*~1*/", false},
		{"other host", &httpResult{Status: 301, Location: "https://other/a*~1*/"}, "http://h/a*~1*/", false},
		{"https to https same", &httpResult{Status: 301, Location: "https://h/a"}, "https://h/a", false},
		{"not a redirect", &httpResult{Status: 200, Location: "https://h/a"}, "http://h/a", false},
		{"https slash add", &httpResult{Status: 308, Location: "https://h/dir/"}, "https://h/dir", true},
	}
	for _, tc := range cases {
		if got := isCanonicalRedirect(tc.res, tc.url); got != tc.want {
			t.Errorf("%s: isCanonicalRedirect = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCanonicalRedirectIsNotVulnerable(t *testing.T) {
	// Baseline wildcard probes (*7*/) get 403, while tilde probes answer with a
	// plain http->https redirect. Without redirect filtering this would be
	// mistaken for an 8.3 match (pos=301 vs neg=403).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.ContainsAny(p, "*?") {
			if strings.Contains(p, "~") {
				w.Header().Set("Location", "https://"+r.Host+p)
				w.WriteHeader(http.StatusMovedPermanently)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	s, err := New(Options{Timeout: 3 * time.Second, Retries: 0, DetectOnly: true}, Events{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	sum := s.Scan(context.Background(), []string{srv.URL})
	if sum.Vulnerable != 0 || sum.Skipped != 1 {
		t.Errorf("summary = %+v, want vulnerable=0 skipped=1 (redirects are not 8.3 matches)", sum)
	}
}

func TestScanFollowsHTTPSRedirect(t *testing.T) {
	target := httptest.NewUnstartedServer(iismock.New(false))
	target.StartTLS()
	defer target.Close()

	// Plain HTTP front end that redirects everything to the HTTPS target.
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.RequestURI(), http.StatusMovedPermanently)
	}))
	defer redirector.Close()

	var mu sync.Mutex
	var targetEv TargetInfo
	var detections []DetectionInfo
	var dirs []DirSummary
	events := Events{
		OnTarget:    func(i TargetInfo) { mu.Lock(); targetEv = i; mu.Unlock() },
		OnDetection: func(d DetectionInfo) { mu.Lock(); detections = append(detections, d); mu.Unlock() },
		OnDirDone:   func(d DirSummary) { mu.Lock(); dirs = append(dirs, d); mu.Unlock() },
	}
	s, err := New(Options{
		Insecure:     true, // httptest TLS certificate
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

	sum := s.Scan(context.Background(), []string{redirector.URL})
	if !targetEv.Reachable || !targetEv.RedirectFollowed || targetEv.Redirect != target.URL+"/" {
		t.Errorf("target event = %+v, want redirect followed to %s/", targetEv, target.URL)
	}
	if !strings.HasPrefix(targetEv.URL, "http://") {
		t.Errorf("TargetInfo.URL = %q, want the original http:// URL preserved", targetEv.URL)
	}
	if sum.Reachable != 1 || sum.Vulnerable != 1 || sum.Skipped != 0 || sum.Findings != 12 || sum.Resolved != 11 || sum.Sensitive != 4 || sum.Alerts != 4 {
		t.Errorf("summary = %+v, want full enumeration on the upgraded HTTPS URL", sum)
	}
	if len(detections) != 3 {
		t.Fatalf("got %d detections, want 3", len(detections))
	}
	root := detections[0]
	if root.Target != target.URL+"/" || root.StatusPos != 200 || root.Method != "OPTIONS" {
		t.Errorf("root detection = %+v, want detection on %s/ with sane markers (not 301 redirects)", root, target.URL)
	}
	// Directory summaries: root 9 findings / 1 dir, administrator 2 / 1, backupfiles 1 / 0.
	if len(dirs) != 3 {
		t.Fatalf("got %d dir summaries, want 3: %+v", len(dirs), dirs)
	}
	wantDirs := map[string][2]int{"/": {9, 1}, "/administrator/": {2, 1}, "/administrator/backupfiles/": {1, 0}}
	for _, d := range dirs {
		w, ok := wantDirs[d.Dir]
		if !ok {
			t.Errorf("unexpected dir summary %+v", d)
			continue
		}
		if d.Findings != w[0] || d.Dirs != w[1] {
			t.Errorf("%s: findings/dirs = %d/%d, want %d/%d", d.Dir, d.Findings, d.Dirs, w[0], w[1])
		}
		if d.Target != target.URL+"/" {
			t.Errorf("%s: target = %q, want %q", d.Dir, d.Target, target.URL+"/")
		}
	}
}

func TestApplyCharsetFallback(t *testing.T) {
	s := &Scanner{opts: Options{Chars: "ABCDE", ExtChars: "XYZ"}}
	det := &Detection{
		Tildes:    []string{"~1", "~2"},
		FileChars: map[string]string{"~1": "", "~2": "AB"},
		ExtChars:  map[string]string{"~1": "", "~2": "XY"},
	}
	s.applyCharsetFallback("http://h/", det)
	if det.FileChars["~1"] != "ABCDE" || det.ExtChars["~1"] != "XYZ" {
		t.Errorf("~1 charsets = %q/%q, want fallback ABCDE/XYZ", det.FileChars["~1"], det.ExtChars["~1"])
	}
	if det.FileChars["~2"] != "AB" || det.ExtChars["~2"] != "XY" {
		t.Errorf("non-empty charsets must be left unchanged: %q/%q", det.FileChars["~2"], det.ExtChars["~2"])
	}

	// An empty extension set alone (filenames were discovered) is legitimate:
	// the directory simply may contain no files with extensions.
	det2 := &Detection{
		Tildes:    []string{"~1"},
		FileChars: map[string]string{"~1": "AB"},
		ExtChars:  map[string]string{"~1": ""},
	}
	s.applyCharsetFallback("http://h/", det2)
	if det2.ExtChars["~1"] != "" {
		t.Errorf("extension charset = %q, want empty (kept) when filename chars exist", det2.ExtChars["~1"])
	}
}
