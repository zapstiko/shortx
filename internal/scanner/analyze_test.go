package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClassifySensitive(t *testing.T) {
	cases := []struct {
		f          Finding
		want       bool
		wantReason string
	}{
		{Finding{Kind: KindFile, Resolved: true, FullName: "web.config"}, true, "sensitive extension .config"},
		{Finding{Kind: KindFile, Resolved: true, FullName: "backup.zip"}, true, "sensitive extension .zip"},
		{Finding{Kind: KindFile, Resolved: true, FullName: "appsettings.json"}, true, `name contains "appsettings"`},
		{Finding{Kind: KindFile, Resolved: true, FullName: "default.aspx"}, false, ""},
		{Finding{Kind: KindDir, Resolved: true, FullName: "backupfiles"}, false, ""},
		{Finding{Kind: KindFile, ExtPart: ".CON"}, true, "configuration file type (.CON)"},
		{Finding{Kind: KindFile, ExtPart: ".BCK"}, false, ""},
		{Finding{Kind: KindFile, ExtPart: ".ASP"}, false, ""},
		{Finding{Kind: KindFile, ExtPart: ""}, false, ""},
	}
	for _, tc := range cases {
		got, why := classifySensitive(&tc.f)
		if got != tc.want || why != tc.wantReason {
			t.Errorf("classifySensitive(%+v) = %v,%q want %v,%q", tc.f, got, why, tc.want, tc.wantReason)
		}
	}
}

func TestAnalyzeResponse(t *testing.T) {
	hasReason := func(reasons []string, substr string) bool {
		for _, r := range reasons {
			if strings.Contains(r, substr) {
				return true
			}
		}
		return false
	}

	// Ordinary 404 page: nothing interesting.
	if r := analyzeResponse(404, http.Header{}, []byte("<html>not found</html>"), false); len(r) != 0 {
		t.Errorf("plain 404 produced reasons: %v", r)
	}

	// Sensitive file that is not accessible: no "accessible" reason.
	if r := analyzeResponse(403, http.Header{}, []byte("forbidden"), true); len(r) != 0 {
		t.Errorf("403 sensitive response produced reasons: %v", r)
	}

	cases := []struct {
		name      string
		status    int
		header    http.Header
		body      string
		sensitive bool
		want      []string
	}{
		{"connection string", 200, nil, `<configuration><connectionStrings><add connectionString="Server=.;Password=x"/></connectionStrings></configuration>`, true, []string{"connection string exposed", "sensitive file is accessible (HTTP 200)"}},
		{"machine key", 200, nil, `<configuration><system.web><machineKey validationKey="ABCD" decryptionKey="EF01"/></system.web></configuration>`, true, []string{"machineKey exposed", "sensitive file is accessible (HTTP 200)"}},
		{"configuration content", 200, nil, `<configuration><appSettings><add key="x" value="y"/></appSettings></configuration>`, false, []string{"configuration file content exposed"}},
		{"aspnet error", 500, nil, `<html>Server Error in '/' Application. Stack Trace: System.Web.HttpUnhandledException</html>`, false, []string{"stack trace exposed"}},
		{"sql error", 500, nil, `SQLSTATE[42000]: Syntax error`, false, []string{"database error details"}},
		{"directory listing", 200, nil, `<A HREF="/">[To Parent Directory]</A>`, false, []string{"directory listing exposed"}},
		{"private key", 200, nil, "-----BEGIN RSA PRIVATE KEY-----\nMIIE...", false, []string{"private key material exposed"}},
		{"x-sourcefiles header", 200, http.Header{"X-Sourcefiles": []string{"=?UTF-8?B?..."}}, "plain", false, []string{"X-SourceFiles header"}},
		{"sensitive accessible only", 200, nil, "web-config-body", true, []string{"sensitive file is accessible (HTTP 200)"}},
	}
	for _, tc := range cases {
		h := tc.header
		if h == nil {
			h = http.Header{}
		}
		reasons := analyzeResponse(tc.status, h, []byte(tc.body), tc.sensitive)
		for _, want := range tc.want {
			if !hasReason(reasons, want) {
				t.Errorf("%s: reasons %v missing %q", tc.name, reasons, want)
			}
		}
		if len(reasons) != len(tc.want) {
			t.Errorf("%s: got %d reasons %v, want %d (%v)", tc.name, len(reasons), reasons, len(tc.want), tc.want)
		}
	}
}

func TestInspectResolvedSensitiveResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/web.config" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<configuration><connectionStrings><add name="db" connectionString="Server=.;Password=secret"/></connectionStrings></configuration>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	s, err := New(Options{Autocomplete: AutocompleteNone, Timeout: 2 * time.Second, Retries: 0}, Events{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	d := newDirScan(s, srv.URL+"/", srv.URL+"/", "", &Detection{Method: "GET"}, 0)

	f := &Finding{
		Kind:            KindFile,
		FullURL:         srv.URL + "/web.config",
		Sensitive:       true,
		SensitiveReason: "sensitive extension .config",
	}
	alerts := s.inspectResolved(context.Background(), d, f)
	if !f.Accessible || f.HTTPStatus != http.StatusOK {
		t.Errorf("finding accessibility = %v/%d, want true/200", f.Accessible, f.HTTPStatus)
	}
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1: %+v", len(alerts), alerts)
	}
	a := alerts[0]
	if a.Kind != AlertSensitive || a.URL != f.FullURL || a.Status != http.StatusOK || a.Target != srv.URL+"/" {
		t.Errorf("unexpected alert: %+v", a)
	}
	for _, want := range []string{"connection string exposed in response", "sensitive file is accessible (HTTP 200)"} {
		if !strings.Contains(a.Reason, want) {
			t.Errorf("alert reason %q missing %q", a.Reason, want)
		}
	}
}
