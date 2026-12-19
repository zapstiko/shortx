package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeTarget(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"example.com", "https://example.com/", false},
		{"example.com/app", "https://example.com/app/", false},
		{"http://example.com", "http://example.com/", false},
		{"http://example.com/", "http://example.com/", false},
		{"http://example.com/app", "http://example.com/app/", false},
		{"http://example.com/app/", "http://example.com/app/", false},
		{"https://example.com/app?x=1#frag", "https://example.com/app/", false},
		{"http://example.com/a%20b", "http://example.com/a%20b/", false},
		{"http://user:pass@example.com/", "http://user:pass@example.com/", false},
		{"HTTP://Example.COM/Path", "http://Example.COM/Path/", false},
		{"  http://example.com  ", "http://example.com/", false},
		{"", "", true},
		{"   ", "", true},
		{"ftp://example.com/", "", true},
		{"http://", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizeTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeTarget(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeTarget(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestOptionsNormalizeDefaults(t *testing.T) {
	o := Options{}
	if err := o.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if o.Concurrency != DefaultConcurrency || o.Timeout != DefaultTimeout || o.Retries != 0 {
		t.Errorf("unexpected defaults: %+v", o)
	}
	if o.UserAgent != DefaultUserAgent || o.Autocomplete != AutocompleteAuto {
		t.Errorf("unexpected defaults: %+v", o)
	}
	if o.Chars != DefaultChars || o.ExtChars != DefaultExtChars {
		t.Errorf("chars = %q / %q", o.Chars, o.ExtChars)
	}
	if o.MaxDepth != DefaultMaxDepth {
		t.Errorf("MaxDepth = %d, want default %d", o.MaxDepth, DefaultMaxDepth)
	}
}

func TestOptionsNormalizeCustomChars(t *testing.T) {
	o := Options{Chars: "abcabc_ .*?-", ExtChars: "xyzXYZ!"}
	if err := o.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if o.Chars != "ABC_-" {
		t.Errorf("Chars = %q, want %q", o.Chars, "ABC_-")
	}
	if o.ExtChars != "XYZ!" {
		t.Errorf("ExtChars = %q, want %q", o.ExtChars, "XYZ!")
	}
}

func TestOptionsValidate(t *testing.T) {
	bad := []Options{
		{Autocomplete: "bogus"},
		{Method: "BAD METHOD"},
		{Method: "GET\r\nX: y"},
		{BasicAuth: "nocolon"},
		{ProxyURL: "not a url"},
		{Headers: []string{"NoColonHere"}},
		{Chars: " .*?/\\:<>|\" "},
	}
	for i, o := range bad {
		if err := o.Normalize(); err == nil {
			t.Errorf("case %d: expected validation error for %+v", i, o)
		}
	}

	good := Options{
		Autocomplete: "METHOD",
		Method:       "options",
		BasicAuth:    "user:pass",
		ProxyURL:     "http://127.0.0.1:8080",
		Headers:      []string{"Host: example.com", "X-Test: 1"},
		Suffix:       strPtr(""),
		Patience:     5,
	}
	if err := good.Normalize(); err != nil {
		t.Fatalf("Normalize good options: %v", err)
	}
	if good.Autocomplete != AutocompleteMethod || good.Method != "OPTIONS" || good.Patience != 1 {
		t.Errorf("unexpected normalization: %+v", good)
	}
}

func strPtr(s string) *string { return &s }

func TestNewRejectsInvalidOptions(t *testing.T) {
	if _, err := New(Options{Headers: []string{"bad"}}, Events{}); err == nil {
		t.Error("expected error for invalid header")
	}
	if _, err := New(Options{Wordlists: []string{"/definitely/not/a/wordlist/file.txt"}}, Events{}); err == nil {
		t.Error("expected error for missing wordlist")
	}
}

func TestEscapeName(t *testing.T) {
	tests := map[string]string{
		"web.config": "web.config",
		"WEB~1.CON":  "WEB~1.CON",
		"a b":        "a%20b",
		"a#b":        "a%23b",
		"a&b":        "a%26b",
		"a+b":        "a%2Bb",
		"a'b":        "a%27b",
		"a(b)c":      "a%28b%29c",
		"a!b$c":      "a%21b%24c",
		"a{b}c":      "a%7Bb%7Dc",
		"a%20b":      "a%2520b",
		"AZaz09-_.~": "AZaz09-_.~",
	}
	for in, want := range tests {
		if got := escapeName(in); got != want {
			t.Errorf("escapeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMakePattern(t *testing.T) {
	tests := []struct {
		file, tilde, ext string
		want             string
		partial          bool
	}{
		{"WEB", "~1", ".CON", "WEB~1.CON?", true},
		{"WEB", "~1", "", "WEB~1", false},
		{"DEFAUL", "~1", ".ASP", "DEFAUL?~1.ASP?", true},
		{"DEFAU", "~2", ".AS", "DEFAU~2.AS", false},
		{"ADMINI", "~1", "", "ADMINI?~1", true},
		{"TEST", "~1", ".SOA", "TEST~1.SOA?", true},
	}
	for _, tc := range tests {
		got, partial := makePattern(tc.file, tc.tilde, tc.ext)
		if got != tc.want || partial != tc.partial {
			t.Errorf("makePattern(%q,%q,%q) = %q,%v want %q,%v", tc.file, tc.tilde, tc.ext, got, partial, tc.want, tc.partial)
		}
	}
}

func TestShortNameParts(t *testing.T) {
	tests := []struct {
		base, ext  string
		wantBase   string
		wantExt    string
		wantNeeded bool
		wantOK     bool
	}{
		{"web", "config", "WEB", "CON", true, true},
		{"default", "aspx", "DEFAUL", "ASP", true, true},
		{"default", "asp", "DEFAUL", "ASP", false, true}, // DEFAULT.ASP already fits 8.3
		{"global", "asax", "GLOBAL", "ASA", true, true},
		{"iisstart", "htm", "IISSTA", "HTM", false, true}, // IISSTART.HTM already fits 8.3
		{"administrator", "", "ADMINI", "", true, true},
		{"aspnet_client", "", "ASPNET", "", true, true},
		{"database_backup", "bak", "DATABA", "BAK", true, true},
		{"my file", "txt", "MYFILE", "TXT", true, true},
		{"a+b", "txt", "A_B", "TXT", true, true},
		{"file.name", "txt", "FILENA", "TXT", true, true},
		{"short", "htm", "SHORT", "HTM", false, true}, // already fits 8.3
		{"index", "html", "INDEX", "HTM", true, true},
		{"noext", "", "NOEXT", "", false, true}, // fits 8.3
		{"longextension", "txtx", "LONGEX", "TXT", true, true},
		{".htaccess", "", "HTACCE", "", true, true},
		{"bad<name", "txt", "", "", false, false},
		{"bad", "t?t", "", "", false, false},
		{"   ", "txt", "", "", false, false},
	}
	for _, tc := range tests {
		sb, se, needed, ok := shortNameParts(tc.base, tc.ext)
		if sb != tc.wantBase || se != tc.wantExt || needed != tc.wantNeeded || ok != tc.wantOK {
			t.Errorf("shortNameParts(%q,%q) = (%q,%q,%v,%v), want (%q,%q,%v,%v)",
				tc.base, tc.ext, sb, se, needed, ok, tc.wantBase, tc.wantExt, tc.wantNeeded, tc.wantOK)
		}
	}
}

func TestNormalizeWord(t *testing.T) {
	tests := map[string]string{
		"web.config":                    "web.config",
		"  web.config  ":                "web.config",
		"/admin/web.config":             "web.config",
		`C:\inetpub\wwwroot\web.config`: "web.config",
		"phpmyadmin/":                   "phpmyadmin",
		"/admin/backup_files/":          "backup_files",
		`C:\inetpub\wwwroot\config\`:    "config",
		"/":                             "",
		"web.config?x=1":                "web.config",
		"web.config#frag":               "web.config",
		`"web.config"`:                  "web.config",
		"'web.config'":                  "web.config",
		"web.config.":                   "web.config",
		"# comment":                     "",
		"// comment":                    "",
		"":                              "",
		"   ":                           "",
	}
	for in, want := range tests {
		if got := normalizeWord(in); got != want {
			t.Errorf("normalizeWord(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWordIndexMatching(t *testing.T) {
	idx := &wordIndex{byBase: map[string][]wordCandidate{}, seen: map[string]bool{}}
	idx.addText(`
# comment
web.config
web.config
default.asp
default.aspx
administrator
aspnet_client
short.htm
bad<name>.txt
httpd.conf
my file.txt
`)

	if idx.count != 6 {
		t.Fatalf("indexed %d candidates, want 6 (duplicates and 8.3-fitting names skipped)", idx.count)
	}

	cases := []struct {
		file, ext string
		want      []string
	}{
		{"WEB", ".CON", []string{"web.config"}},
		{"WEB", ".C", []string{"web.config"}},
		{"web", ".CON", []string{"web.config"}},
		{"WEB", "", nil},
		{"DEFAUL", ".ASP", []string{"default.aspx"}},
		{"DEFAUL", ".AS", []string{"default.aspx"}},
		{"DEFAUL", ".A", []string{"default.aspx"}},
		{"DEFAUL", ".HTM", nil},
		{"ADMINI", "", []string{"administrator"}},
		{"ASPNET", "", []string{"aspnet_client"}},
		{"MYFILE", ".TXT", []string{"my file.txt"}},
		{"HTTPD", ".CON", []string{"httpd.conf"}},
		{"NOPE", ".CON", nil},
	}
	for _, tc := range cases {
		var got []string
		for _, c := range idx.candidates(tc.file, tc.ext) {
			got = append(got, c.Name)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("candidates(%q,%q) = %v, want %v", tc.file, tc.ext, got, tc.want)
		}
	}
}

func TestBuiltinWordlist(t *testing.T) {
	idx, err := loadWordIndex(nil, true)
	if err != nil {
		t.Fatalf("loadWordIndex: %v", err)
	}
	if idx.count < 24000 {
		t.Errorf("built-in wordlists have only %d usable candidates, want 24000+", idx.count)
	}
	find := func(file, ext, want string) {
		t.Helper()
		for _, c := range idx.candidates(file, ext) {
			if c.Name == want {
				return
			}
		}
		t.Errorf("built-in wordlist: %q not a candidate for %s + %s", want, file, ext)
	}
	find("WEB", ".CON", "web.config")
	find("DEFAUL", ".ASP", "default.aspx")
	find("GLOBAL", ".ASA", "global.asax")
	find("IISSTA", ".HTM", "iisstart.html")
	find("ADMINI", "", "administrator")
	find("ASPNET", "", "aspnet_client")
	find("APPSET", ".JSO", "appsettings.json")
	find("CONNEC", ".CON", "connectionstrings.config")
	find("BACKUP", "", "backupfiles")
	// Entries from the embedded extended IIS wordlist.
	find("PHPMYA", "", "phpmyadmin")
	find("CROSSD", ".XML", "crossdomain.xml")
	find("MACHIN", ".CON", "machine.config")
}

func TestClientHeadersAndAuth(t *testing.T) {
	var mu sync.Mutex
	got := make(map[string]string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got["Host"] = r.Host
		got["X-Custom"] = r.Header.Get("X-Custom")
		got["User-Agent"] = r.Header.Get("User-Agent")
		got["Cookie"] = r.Header.Get("Cookie")
		got["Authorization"] = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	opts := Options{
		Concurrency: 4,
		Timeout:     2 * time.Second,
		Headers:     []string{"Host: custom.example", "X-Custom: abc", "User-Agent: explicit-agent"},
		Cookie:      "session=xyz",
		UserAgent:   "default-agent",
		BasicAuth:   "alice:secret",
	}
	if err := opts.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	stats := &clientStats{}
	c, err := newClient(&opts, stats)
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	defer c.close()

	res, err := c.do(context.Background(), "GET", srv.URL+"/")
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if res.Status != 200 {
		t.Fatalf("status = %d", res.Status)
	}
	mu.Lock()
	defer mu.Unlock()
	if got["X-Custom"] != "abc" {
		t.Errorf("X-Custom = %q, want abc", got["X-Custom"])
	}
	if got["Host"] != "custom.example" {
		t.Errorf("Host = %q, want custom.example", got["Host"])
	}
	if got["User-Agent"] != "explicit-agent" {
		t.Errorf("User-Agent = %q, want explicit-agent", got["User-Agent"])
	}
	if got["Cookie"] != "session=xyz" {
		t.Errorf("Cookie = %q, want session=xyz", got["Cookie"])
	}
	if !strings.HasPrefix(got["Authorization"], "Basic ") {
		t.Errorf("Authorization = %q, want Basic auth", got["Authorization"])
	}
	if stats.requests.Load() != 1 {
		t.Errorf("requests = %d, want 1", stats.requests.Load())
	}
}

func TestExtensionList(t *testing.T) {
	idx, err := loadWordIndex(nil, true)
	if err != nil {
		t.Fatalf("loadWordIndex: %v", err)
	}
	if len(idx.exts) < 650 {
		t.Errorf("built-in extension list has only %d entries, want 650+", len(idx.exts))
	}
	wantShort := map[string]string{
		"aspx": "ASP", "asp": "ASP", "ashx": "ASH", "asmx": "ASM", "asax": "ASA",
		"ascx": "ASC", "axd": "AXD", "master": "MAS", "sitemap": "SIT",
		"browser": "BRO", "skin": "SKI", "xamlx": "XAM", "xoml": "XOM",
		"svc": "SVC", "cshtml": "CSH", "vbhtml": "VBH", "razor": "RAZ",
		"config": "CON", "soap": "SOA", "bak": "BAK", "php": "PHP",
		"zip": "ZIP", "html": "HTM", "json": "JSO", "7z": "7Z",
		"htaccess": "HTA", "htpasswd": "HTP", "xdt": "XDT", "csdef": "CSD",
		"cscfg": "CSC", "mof": "MOF", "resx": "RES", "webinfo": "WEB",
		"sqlite": "SQL", "pem": "PEM", "ps1": "PS1", "xlsx": "XLS",
	}
	got := make(map[string]string, len(idx.exts))
	for _, e := range idx.exts {
		if seen, dup := got[e.Ext]; dup {
			t.Errorf("duplicate extension %q (as %q)", e.Ext, seen)
		}
		got[e.Ext] = e.Short
		if e.Short == "" || len(e.Short) > 3 {
			t.Errorf("extension %q has invalid short form %q", e.Ext, e.Short)
		}
		if strings.HasPrefix(e.Ext, ".") || e.Ext != strings.ToLower(e.Ext) {
			t.Errorf("extension %q is not normalized", e.Ext)
		}
	}
	for ext, want := range wantShort {
		if got[ext] != want {
			t.Errorf("extension %q short form = %q (present=%v), want %q", ext, got[ext], ext != "" && got[ext] != "", want)
		}
	}

	// The extension list belongs to the built-in data set.
	bare, err := loadWordIndex(nil, false)
	if err != nil {
		t.Fatalf("loadWordIndex: %v", err)
	}
	if len(bare.exts) != 0 {
		t.Errorf("extensions were loaded without the built-in wordlist")
	}
}

func TestCandidatesWithExtensions(t *testing.T) {
	idx, err := loadWordIndex(nil, true)
	if err != nil {
		t.Fatalf("loadWordIndex: %v", err)
	}
	has := func(cands []wordCandidate, name string) bool {
		for _, c := range cands {
			if c.Name == name {
				return true
			}
		}
		return false
	}
	count := func(cands []wordCandidate, name string) int {
		n := 0
		for _, c := range cands {
			if strings.EqualFold(c.Name, name) {
				n++
			}
		}
		return n
	}

	// Extension mixing: TEST~1.SOA yields test.soap from the wordlist stem "test".
	if !has(idx.candidatesWithExtensions("TEST", ".SOA"), "test.soap") {
		t.Errorf("TEST/.SOA candidates missing generated test.soap")
	}
	if !has(idx.candidatesWithExtensions("TEST", ".SO"), "test.soap") {
		t.Errorf("TEST/.SO candidates missing generated test.soap (partial extension prefix)")
	}
	if has(idx.candidatesWithExtensions("TEST", ".CON"), "test.soap") {
		t.Errorf("TEST/.CON candidates unexpectedly include test.soap")
	}
	for _, tc := range []struct{ file, ext, want string }{
		{"REDIRE", ".ASP", "redirect.aspx"},
		{"MOBILE", ".ASP", "mobile.aspx"},
		{"SECRET", ".CON", "secret.config"},
		{"DATABA", ".BAK", "database_backup.bak"},
		{"ADMINI", ".ASP", "administrator.aspx"},
		{"WEB", ".XDT", "web.xdt"},
		{"WEB", ".TRA", "web.transform"},
	} {
		if !has(idx.candidatesWithExtensions(tc.file, tc.ext), tc.want) {
			t.Errorf("%s/%s candidates missing generated %q", tc.file, tc.ext, tc.want)
		}
	}

	// Findings without an extension are not mixed with extensions.
	plain := idx.candidatesWithExtensions("README", "")
	if len(plain) != len(idx.candidates("README", "")) {
		t.Errorf("extension-less finding gained extension candidates: %d vs %d", len(plain), len(idx.candidates("README", "")))
	}

	// Direct wordlist candidates keep priority, and no duplicates are produced.
	cands := idx.candidatesWithExtensions("WEB", ".CON")
	if len(cands) == 0 || cands[0].Name != "web.config" {
		t.Errorf("first WEB/.CON candidate = %v, want web.config first", cands)
	}
	if n := count(cands, "web.config"); n != 1 {
		t.Errorf("web.config appears %d times, want 1", n)
	}
	seen := make(map[string]bool, len(cands))
	for _, c := range cands {
		lower := strings.ToLower(c.Name)
		if seen[lower] {
			t.Errorf("duplicate candidate %q", c.Name)
		}
		seen[lower] = true
	}
}

func TestStemKey(t *testing.T) {
	tests := []struct {
		base   string
		want   string
		wantOK bool
	}{
		{"index", "INDEX", true},
		{"administrator", "ADMINI", true},
		{"database_backup", "DATABA", true},
		{"default.aspx", "DEFAUL", true},
		{"my file", "MYFILE", true},
		{"a+b", "A_B", true},
		{"bad<name", "", false},
		{"", "", false},
		{"   ", "", false},
	}
	for _, tc := range tests {
		got, ok := stemKey(tc.base)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("stemKey(%q) = %q,%v want %q,%v", tc.base, got, ok, tc.want, tc.wantOK)
		}
	}
}
