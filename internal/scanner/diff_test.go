package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFingerprintDynamicNormalizationAndComparison(t *testing.T) {
	mkRes := func(status int, contentType, body string) *httpResult {
		h := http.Header{}
		if contentType != "" {
			h.Set("Content-Type", contentType)
		}
		return &httpResult{Status: status, Header: h, Body: []byte(body), ContentLength: int64(len(body))}
	}
	bodyA := `<html><title>Error</title><body>path=/a*~1*/ time=2026-12-20T12:34:56Z id=123e4567-e89b-12d3-a456-426614174000 hex=0123456789abcdef num=123456789012 <input name="__RequestVerificationToken" type="hidden" value="token-aaaaaaaaaaaa"></body></html>`
	bodyB := `<html><title>Error</title><body>path=/different*~9*/ time=2027-01-02T03:04:05Z id=ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb hex=fedcba9876543210 num=999999999999 <input name="__RequestVerificationToken" type="hidden" value="token-bbbbbbbbbbbb"></body></html>`
	fpA := fingerprintResponse(mkRes(404, "text/html; charset=utf-8", bodyA), "http://target/a*~1*/")
	fpB := fingerprintResponse(mkRes(404, "text/html; charset=utf-8", bodyB), "http://target/different*~9*/")
	if diff := compareFingerprints(fpA, fpB); diff.Different {
		t.Fatalf("dynamically normalized responses should compare equal, got: %s\nA=%s\nB=%s", diff.Reason, fpA.Normalized, fpB.Normalized)
	}

	// Status alone.
	same := mkRes(404, "text/html; charset=utf-8", bodyA)
	statusDiff := mkRes(200, "text/html; charset=utf-8", bodyA)
	d := compareFingerprints(fingerprintResponse(same, "http://target/a*~1*/"), fingerprintResponse(statusDiff, "http://target/a*~1*/"))
	if !d.Different || !d.StatusChanged || !strings.Contains(d.Reason, "status 404→200") {
		t.Errorf("status difference not detected: %+v", d)
	}

	// Relevant header alone.
	headerDiff := mkRes(404, "application/json", bodyA)
	d = compareFingerprints(fingerprintResponse(same, "http://target/a*~1*/"), fingerprintResponse(headerDiff, "http://target/a*~1*/"))
	if !d.Different || !d.HeaderChanged || !strings.Contains(d.Reason, "relevant headers") {
		t.Errorf("header difference not detected: %+v", d)
	}

	// Body content alone (same status, headers and length).
	bodyA1 := "alpha beta gamma delta epsilon zeta eta theta iota kappa"
	bodyA2 := "one two three four five six seven eight nine ten eleven"
	d = compareFingerprints(
		fingerprintResponse(mkRes(200, "text/plain", bodyA1), "http://target/x"),
		fingerprintResponse(mkRes(200, "text/plain", bodyA2), "http://target/x"),
	)
	if !d.Different || !d.BodyChanged || !strings.Contains(d.Reason, "body fingerprint") {
		t.Errorf("body fingerprint difference not detected: %+v", d)
	}

	// Length difference.
	d = compareFingerprints(
		fingerprintResponse(mkRes(200, "text/plain", "short"), "http://target/x"),
		fingerprintResponse(mkRes(200, "text/plain", "a much longer response body"), "http://target/x"),
	)
	if !d.Different || !d.LengthChanged || !strings.Contains(d.Reason, "normalized length") {
		t.Errorf("length difference not detected: %+v", d)
	}

	// Nearly identical dynamic page (one unnormalized token changes) is still
	// recognized as the same response by token similarity.
	words := "the quick brown fox jumps over the lazy dog while iis serves content to many clients every single day without fail"
	d = compareFingerprints(
		fingerprintResponse(mkRes(200, "text/html", words+" tokenone"), "http://target/x"),
		fingerprintResponse(mkRes(200, "text/html", words+" tokentwo"), "http://target/x"),
	)
	if d.Different {
		t.Errorf("highly similar dynamic pages should compare equal, got: %s", d.Reason)
	}
}

func TestDetectionInconclusiveOnIdenticalResponses(t *testing.T) {
	var counter atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := counter.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		// Every response is the same SPA/error template; only dynamic values
		// (path, timestamp, hex id, numeric id, CSRF token) change.
		fmt.Fprintf(w, `<html><title>SPA</title><body><p>path=%s</p><p>time=2026-12-20T12:34:%02dZ</p><p>hex=%016x</p><p>num=12345678%04d</p><input name="__RequestVerificationToken" type="hidden" value="tok-%d"></body></html>`,
			r.URL.Path, n%60, n, n, n)
	}))
	defer srv.Close()

	var mu sync.Mutex
	var logs []LogEntry
	var detections []DetectionInfo
	s, err := New(Options{Timeout: 3 * time.Second, Retries: 0, DetectOnly: true}, Events{
		OnDetection: func(d DetectionInfo) { mu.Lock(); detections = append(detections, d); mu.Unlock() },
		OnLog:       func(l LogEntry) { mu.Lock(); logs = append(logs, l); mu.Unlock() },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	sum := s.Scan(context.Background(), []string{srv.URL})

	if sum.Vulnerable != 0 || sum.Findings != 0 || sum.Inconclusive != 1 {
		t.Errorf("summary = %+v, want vulnerable=0 findings=0 inconclusive=1", sum)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(detections) != 1 {
		t.Fatalf("got %d detections, want 1: %+v", len(detections), detections)
	}
	d := detections[0]
	if d.Vulnerable || d.Classification != VerdictInconclusive {
		t.Errorf("detection = %+v, want INCONCLUSIVE and not vulnerable", d)
	}
	if !strings.Contains(d.Reason, "identical responses") || !strings.Contains(d.Reason, "limitation") {
		t.Errorf("reason = %q, want identical-responses limitation", d.Reason)
	}
	foundInconclusiveLog := false
	for _, l := range logs {
		if strings.Contains(l.Message, "INCONCLUSIVE") && strings.Contains(l.Message, "identical responses") {
			foundInconclusiveLog = true
			break
		}
	}
	if !foundInconclusiveLog {
		t.Errorf("logs missing INCONCLUSIVE identical-responses diagnostic")
	}
}

func TestDetectionRejectsGenericTildeResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(r.URL.Path, "*") && strings.Contains(r.URL.Path, "~1") {
			// Generic WAF-like response for every ~1 wildcard request, including
			// the random non-existent prefix control.
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "<html><body>generic tilde page for %s</body></html>", r.URL.Path)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("missing"))
	}))
	defer srv.Close()

	var mu sync.Mutex
	var logs []LogEntry
	s, err := New(Options{Timeout: 3 * time.Second, Retries: 0, DetectOnly: true}, Events{
		OnLog: func(l LogEntry) { mu.Lock(); logs = append(logs, l); mu.Unlock() },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	var det DetectionInfo
	s.events.OnDetection = func(d DetectionInfo) { det = d }
	sum := s.Scan(context.Background(), []string{srv.URL})
	if sum.Vulnerable != 0 || sum.Inconclusive != 0 {
		t.Errorf("summary = %+v, want rejected (vulnerable=0 inconclusive=0)", sum)
	}
	if det.Vulnerable || det.Classification != VerdictRejected {
		t.Errorf("detection = %+v, want REJECTED", det)
	}
	mu.Lock()
	defer mu.Unlock()
	rejected := false
	for _, l := range logs {
		if strings.Contains(l.Message, "REJECTED") && strings.Contains(l.Message, "non-existent prefix control") {
			rejected = true
			break
		}
	}
	if !rejected {
		t.Errorf("logs missing REJECTED diagnostic for non-existent prefix control")
	}
}

func TestDetectionInconclusiveOnUnstableRepeats(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		seg := strings.Trim(r.URL.Path, "/")
		if strings.HasPrefix(seg, "*~1*") {
			mu.Lock()
			counts[r.URL.Path]++
			n := counts[r.URL.Path]
			mu.Unlock()
			if n%2 == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("first observation body"))
			} else {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("second observation content changed"))
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("missing"))
	}))
	defer srv.Close()

	var logMu sync.Mutex
	var logs []LogEntry
	var det DetectionInfo
	s, err := New(Options{Timeout: 3 * time.Second, Retries: 0, DetectOnly: true}, Events{
		OnDetection: func(d DetectionInfo) { det = d },
		OnLog:       func(l LogEntry) { logMu.Lock(); logs = append(logs, l); logMu.Unlock() },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	sum := s.Scan(context.Background(), []string{srv.URL})
	if sum.Vulnerable != 0 || sum.Findings != 0 || sum.Inconclusive != 1 {
		t.Errorf("summary = %+v, want vulnerable=0 findings=0 inconclusive=1", sum)
	}
	if det.Vulnerable || det.Classification != VerdictInconclusive {
		t.Errorf("detection = %+v, want INCONCLUSIVE", det)
	}
	if !strings.Contains(det.Reason, "repeated tilde observations differed") {
		t.Errorf("reason = %q, want repeated-observations diagnostic", det.Reason)
	}
	logMu.Lock()
	defer logMu.Unlock()
	found := false
	for _, l := range logs {
		if strings.Contains(l.Message, "INCONCLUSIVE") && strings.Contains(l.Message, "repeated observations differed") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("logs missing INCONCLUSIVE repeated-observations diagnostic")
	}
}

func TestDetectionInconclusiveOnUnstableBaseline(t *testing.T) {
	var counter atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := counter.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		if n%2 == 0 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("baseline page variant one"))
		} else {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("baseline page variant two different"))
		}
	}))
	defer srv.Close()

	var det DetectionInfo
	s, err := New(Options{Timeout: 3 * time.Second, Retries: 0, DetectOnly: true}, Events{
		OnDetection: func(d DetectionInfo) { det = d },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	sum := s.Scan(context.Background(), []string{srv.URL})
	if sum.Vulnerable != 0 || sum.Inconclusive != 1 {
		t.Errorf("summary = %+v, want vulnerable=0 inconclusive=1", sum)
	}
	if det.Vulnerable || det.Classification != VerdictInconclusive {
		t.Errorf("detection = %+v, want INCONCLUSIVE", det)
	}
	if !strings.Contains(det.Reason, "baseline responses differed across repeated observations") {
		t.Errorf("reason = %q, want baseline instability diagnostic", det.Reason)
	}
}

func TestDetectionConfirmsSameStatusBodyDifference(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if strings.HasPrefix(r.URL.Path, "/*~1*") {
			// Same HTTP status as the non-existent controls, but a reliably
			// different body/length.
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("found short name evidence"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("missing"))
	}))
	defer srv.Close()

	var det DetectionInfo
	s, err := New(Options{Timeout: 3 * time.Second, Retries: 0, DetectOnly: true}, Events{
		OnDetection: func(d DetectionInfo) { det = d },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	sum := s.Scan(context.Background(), []string{srv.URL})
	if sum.Vulnerable != 1 || sum.Inconclusive != 0 {
		t.Errorf("summary = %+v, want vulnerable=1", sum)
	}
	if !det.Vulnerable || det.Classification != VerdictConfirmed || det.StatusPos != 404 || det.StatusNeg != 404 {
		t.Errorf("detection = %+v, want CONFIRMED via body difference with status 404/404", det)
	}
}

func TestResolutionUsesBodyFingerprintForSoftStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.Method == invalidMethod {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("no method oracle"))
			return
		}
		// Same status (200) and headers for existing and non-existent paths;
		// only the body fingerprint differs.
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/default.aspx" {
			_, _ = w.Write([]byte("existing application page content"))
			return
		}
		_, _ = w.Write([]byte("soft 404 missing page"))
	}))
	defer srv.Close()

	s := newCompleteTestScanner(t, AutocompleteAuto)
	d := newDirScan(s, srv.URL+"/", srv.URL+"/", "", &Detection{}, 0)
	if name, ok := s.resolveName(context.Background(), d, "DEFAUL", ".ASP"); !ok || name != "default.aspx" {
		t.Errorf("resolveName(DEFAUL,.ASP) = %q,%v; want default.aspx,true via body fingerprint", name, ok)
	}
}

func TestResolutionRejectsUnreliableMethodOracle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == invalidMethod {
			// Every path (existing or not) gets the same 405 response, so the
			// method oracle must not be trusted.
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte("method not allowed everywhere"))
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/default.aspx" {
			_, _ = w.Write([]byte("existing application page content"))
			return
		}
		_, _ = w.Write([]byte("soft 404 missing page"))
	}))
	defer srv.Close()

	// Auto mode validates the method oracle against a non-existent control,
	// rejects it, and falls back to the status/body fingerprint oracle.
	s := newCompleteTestScanner(t, AutocompleteAuto)
	d := newDirScan(s, srv.URL+"/", srv.URL+"/", "", &Detection{}, 0)
	if name, ok := s.resolveName(context.Background(), d, "DEFAUL", ".ASP"); !ok || name != "default.aspx" {
		t.Errorf("auto resolveName(DEFAUL,.ASP) = %q,%v; want default.aspx,true via status oracle", name, ok)
	}

	// Forced method mode cannot report the candidate as confirmed because its
	// 405 response is identical to the non-existent "_" control.
	s2 := newCompleteTestScanner(t, AutocompleteMethod)
	d2 := newDirScan(s2, srv.URL+"/", srv.URL+"/", "", &Detection{}, 0)
	if name, ok := s2.resolveName(context.Background(), d2, "DEFAUL", ".ASP"); ok {
		t.Errorf("forced method resolveName(DEFAUL,.ASP) = %q,true; want unresolved (oracle control identical)", name)
	}
}

func TestEnumerationHitRequiresReliableDifference(t *testing.T) {
	// A server that returns the same soft-404 page for every request must not
	// produce enumeration hits even if a detection object has Pos=200.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>soft page %s</body></html>", r.URL.Path)
	}))
	defer srv.Close()

	var mu sync.Mutex
	var logs []LogEntry
	s, err := New(Options{Timeout: 3 * time.Second, Retries: 0}, Events{
		OnLog: func(l LogEntry) { mu.Lock(); logs = append(logs, l); mu.Unlock() },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	base := srv.URL + "/"
	res, err := s.client.do(context.Background(), "GET", base+"*7*/")
	if err != nil {
		t.Fatalf("baseline request: %v", err)
	}
	baseline := fingerprintResponse(res, base+"*7*/")
	det := &Detection{
		Method:     "GET",
		Suffix:     "/",
		Pos:        200,
		Neg:        404,
		baseline:   baseline,
		posByTilde: map[string]int{"~1": 200},
	}
	d := newDirScan(s, base, base, "", det, 0)
	if d.hit(context.Background(), "~1", base+"A*~1*/") {
		t.Fatal("hit returned true for a response identical to the non-existent baseline control")
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, l := range logs {
		if strings.Contains(l.Message, "REJECTED") && strings.Contains(l.Message, "non-existent control") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("logs missing REJECTED diagnostic for identical enumeration response")
	}
}
