package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newCompleteTestScanner(t *testing.T, mode string) *Scanner {
	t.Helper()
	s, err := New(Options{
		Autocomplete: mode,
		Timeout:      2 * time.Second,
		Retries:      0,
	}, Events{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

// TestAutocompleteStatusPerExtensionNegatives verifies that the status oracle
// samples negative responses per candidate extension: a server that answers
// random .aspx paths with 403 while answering random .config paths with 404
// must still resolve an existing web.config that returns 403.
func TestAutocompleteStatusPerExtensionNegatives(t *testing.T) {
	randomExt := regexp.MustCompile(`^/shortx_[0-9a-f]+(\.[A-Za-z0-9]+)?$`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/web.config":
			w.WriteHeader(http.StatusForbidden) // exists, but access is denied
		case r.URL.Path == "/default.aspx":
			w.WriteHeader(http.StatusForbidden) // exists; random .aspx also 403 → indistinguishable
		case randomExt.MatchString(r.URL.Path) && strings.HasSuffix(r.URL.Path, ".aspx"):
			w.WriteHeader(http.StatusForbidden) // any unknown .aspx path is forbidden
		case randomExt.MatchString(r.URL.Path) && strings.HasSuffix(r.URL.Path, ".config"):
			w.WriteHeader(http.StatusNotFound) // unknown .config paths are plain 404
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := newCompleteTestScanner(t, AutocompleteStatus)
	d := newDirScan(s, srv.URL+"/", srv.URL+"/", "", &Detection{}, 0)

	// web.config: 403, while the negative sample for ".config" is 404 → exists.
	if name, ok := s.resolveName(context.Background(), d, "WEB", ".CON"); !ok || name != "web.config" {
		t.Errorf("resolveName(WEB,.CON) = %q,%v; want web.config,true", name, ok)
	}

	// default.aspx: 403, and the negative sample for ".aspx" is also 403, so the
	// status oracle cannot prove it exists and must not claim a match.
	if name, ok := s.resolveName(context.Background(), d, "DEFAUL", ".ASP"); ok {
		t.Errorf("resolveName(DEFAUL,.ASP) = %q,true; want unresolved (403 matches negative sample)", name)
	}
}

// TestAutocompleteAutoFallsBackToMethod verifies that auto mode falls back to
// the "_" method oracle when the status oracle finds nothing (here every GET
// returns 200, so status codes alone cannot distinguish anything).
func TestAutocompleteAutoFallsBackToMethod(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == invalidMethod {
			if r.URL.Path == "/default.aspx" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Soft-404: every GET looks identical, so the status oracle is useless.
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := newCompleteTestScanner(t, AutocompleteAuto)
	d := newDirScan(s, srv.URL+"/", srv.URL+"/", "", &Detection{}, 0)

	// Root "_" returns 404 → auto prefers the status oracle; soft-404s make it
	// find nothing; the method fallback confirms default.aspx with 405.
	if name, ok := s.resolveName(context.Background(), d, "DEFAUL", ".ASP"); !ok || name != "default.aspx" {
		t.Errorf("resolveName(DEFAUL,.ASP) = %q,%v; want default.aspx,true via method fallback", name, ok)
	}

	// Forced status mode must not fall back.
	s2 := newCompleteTestScanner(t, AutocompleteStatus)
	d2 := newDirScan(s2, srv.URL+"/", srv.URL+"/", "", &Detection{}, 0)
	if name, ok := s2.resolveName(context.Background(), d2, "DEFAUL", ".ASP"); ok {
		t.Errorf("forced status mode resolved %q despite soft-404s", name)
	}
}
