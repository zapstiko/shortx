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

func TestThoroughMethodsList(t *testing.T) {
	if len(quickMethods) != 9 {
		t.Errorf("quickMethods has %d entries, want 9", len(quickMethods))
	}
	seen := make(map[string]bool, len(thoroughMethods))
	for _, m := range thoroughMethods {
		if m == "" || m != strings.ToUpper(m) || !validToken(m) {
			t.Errorf("invalid thorough method %q", m)
		}
		if seen[m] {
			t.Errorf("duplicate thorough method %q", m)
		}
		seen[m] = true
	}
	// Every quick method must also be part of the thorough list.
	for _, m := range quickMethods {
		if !seen[m] {
			t.Errorf("thoroughMethods missing quick method %q", m)
		}
	}
	// Full IANA method set plus IIS/legacy and Microsoft Exchange/WebDAV methods.
	want := []string{
		"OPTIONS", "HEAD", "TRACE", "DEBUG", "GET", "POST", "PUT", "PATCH", "DELETE",
		"CONNECT", "PRI", "QUERY",
		"ACL", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
		"SEARCH", "REPORT", "VERSION-CONTROL", "CHECKOUT", "CHECKIN", "UNCHECKOUT",
		"MERGE", "LABEL", "UPDATE", "BIND", "REBIND", "UNBIND", "LINK", "UNLINK",
		"ORDERPATCH", "MKWORKSPACE", "MKACTIVITY", "MKCALENDAR", "BASELINE-CONTROL",
		"MKREDIRECTREF", "UPDATEREDIRECTREF",
		"TRACK", "SOURCE", "PURGE", "PROXY",
		"BMOVE", "BCOPY", "BDELETE", "BPROPFIND", "BPROPPATCH", "X-MS-ENUMATTS",
		"RPC_IN_DATA", "RPC_OUT_DATA", "SUBSCRIBE", "UNSUBSCRIBE", "NOTIFY", "POLL",
		"M-SEARCH",
	}
	if len(thoroughMethods) < len(want) {
		t.Errorf("thoroughMethods has %d entries, want at least %d", len(thoroughMethods), len(want))
	}
	for _, m := range want {
		if !seen[m] {
			t.Errorf("thoroughMethods missing %q", m)
		}
	}
}

// TestScanDiscoversThoroughOnlyMethod verifies that a server which only gives
// an 8.3 signal for an IIS method outside the quick list (SOURCE) is found in
// thorough mode (-p 1) and still enumerated normally.
func TestScanDiscoversThoroughOnlyMethod(t *testing.T) {
	mock := iismock.New(false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only SOURCE produces a working wildcard signal; all other methods
		// answer wildcard probes with a uniform 404.
		if strings.Contains(r.URL.Path, "*") && r.Method != "SOURCE" {
			w.Header().Set("Server", "Microsoft-IIS/10.0")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("no wildcard signal for this method"))
			return
		}
		mock.ServeHTTP(w, r)
	}))
	defer srv.Close()

	newScanner := func(patience int, events Events) *Scanner {
		t.Helper()
		s, err := New(Options{
			Patience:     patience,
			Concurrency:  16,
			Timeout:      5 * time.Second,
			Retries:      0,
			MaxDepth:     DefaultMaxDepth,
			Autocomplete: AutocompleteAuto,
		}, events)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(s.Close)
		return s
	}

	// Quick mode does not include SOURCE, so nothing is detected.
	quick := newScanner(0, Events{})
	qsum := quick.Scan(context.Background(), []string{srv.URL})
	if qsum.Vulnerable != 0 || qsum.Findings != 0 {
		t.Fatalf("quick mode summary = %+v, want no findings (SOURCE is thorough-only)", qsum)
	}

	// Thorough mode tries SOURCE and detects the target with it.
	var mu sync.Mutex
	var detections []DetectionInfo
	events := Events{OnDetection: func(d DetectionInfo) {
		mu.Lock()
		detections = append(detections, d)
		mu.Unlock()
	}}
	thorough := newScanner(1, events)
	sum := thorough.Scan(context.Background(), []string{srv.URL})
	if sum.Vulnerable != 1 || sum.Findings != 12 || sum.Resolved != 11 {
		t.Fatalf("thorough mode summary = %+v, want vulnerable=1 findings=12 resolved=11", sum)
	}
	mu.Lock()
	defer mu.Unlock()
	foundSource := false
	for _, d := range detections {
		if d.Vulnerable && d.Method == "SOURCE" {
			foundSource = true
			break
		}
	}
	if !foundSource {
		t.Errorf("detections = %+v, want a vulnerable detection with method=SOURCE", detections)
	}
}
