package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func makeArchive(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range entries {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o755,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("write tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func binaryNameFor(goos string) string {
	if goos == "windows" {
		return "shortx.exe"
	}
	return "shortx"
}

type fakeRelease struct {
	tag           string
	goos          string
	goarch        string
	binaryContent string
	checksum      string // override; empty means correct checksum
	omitChecksums bool
	omitAsset     bool
	htmlURL       string
	wantToken     string

	apiCalls  atomic.Int64
	downloads atomic.Int64
}

func newFakeReleaseServer(t *testing.T, f *fakeRelease) *httptest.Server {
	t.Helper()
	if f.tag == "" {
		f.tag = "v9.9.9"
	}
	if f.goos == "" {
		f.goos = "linux"
	}
	if f.goarch == "" {
		f.goarch = "amd64"
	}
	ver := strings.TrimPrefix(f.tag, "v")
	dirName := fmt.Sprintf("shortx_%s_%s_%s", ver, f.goos, f.goarch)
	assetName := dirName + ".tar.gz"
	archive := makeArchive(t, map[string]string{
		dirName + "/README.md":                "readme",
		dirName + "/" + binaryNameFor(f.goos): f.binaryContent,
	})
	sum := sha256Hex(archive)
	if f.checksum != "" {
		sum = f.checksum
	}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		f.apiCalls.Add(1)
		if r.Header.Get("User-Agent") == "" {
			t.Errorf("release request has no User-Agent")
		}
		if f.wantToken != "" && r.Header.Get("Authorization") != "Bearer "+f.wantToken {
			t.Errorf("Authorization = %q, want Bearer %s", r.Header.Get("Authorization"), f.wantToken)
		}
		type asset struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		}
		rel := struct {
			TagName string  `json:"tag_name"`
			HTMLURL string  `json:"html_url"`
			Assets  []asset `json:"assets"`
		}{TagName: f.tag, HTMLURL: f.htmlURL}
		if !f.omitAsset {
			rel.Assets = append(rel.Assets, asset{Name: assetName, URL: srv.URL + "/download/" + assetName, Size: int64(len(archive))})
		}
		if !f.omitChecksums {
			rel.Assets = append(rel.Assets, asset{Name: "checksums.txt", URL: srv.URL + "/download/checksums.txt", Size: 100})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		f.downloads.Add(1)
		_, _ = w.Write(archive)
	})
	mux.HandleFunc("/download/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		f.downloads.Add(1)
		fmt.Fprintf(w, "%s  ./%s\n", sum, assetName)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// resolvedTempDir returns a temporary directory with symlinks resolved, so
// path comparisons match filepath.EvalSymlinks results on platforms where the
// temp directory itself lives behind a symlink (e.g. /var -> /private/var).
func resolvedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	return dir
}

func writeFakeExe(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatalf("write fake exe: %v", err)
	}
	return p
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"v1.0.3", "v1.0.2", 1},
		{"1.0.3", "v1.0.3", 0},
		{"v1.0.2", "v1.0.3", -1},
		{"v1.0.10", "v1.0.9", 1},
		{"v2.0", "v1.9.9", 1},
		{"v1.2.3-rc1", "v1.2.3", 0},
		{"dev", "v1.0.0", -1},
		{"v1.0.0", "dev", 1},
		{"V1.1.0", "v1.0.9", 1},
	}
	for _, tc := range tests {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseChecksums(t *testing.T) {
	sumA := strings.Repeat("a", 64)
	sumB := strings.Repeat("B", 64)
	sumC := strings.Repeat("c", 64)
	sumD := strings.Repeat("d", 64)
	data := strings.Join([]string{
		"# comment line",
		"",
		sumA + "  ./shortx_1.0.3_linux_amd64.tar.gz",
		sumB + " *shortx_1.0.3_darwin_arm64.tar.gz\r",
		sumC + "  .\\shortx_1.0.3_windows_amd64.tar.gz",
		sumD + "  dir/sub/shortx_1.0.3_linux_arm64.tar.gz",
		"not-a-hash  shortx_bad.tar.gz",
		"onlyonefield",
	}, "\n")
	got := parseChecksums([]byte(data))
	want := map[string]string{
		"shortx_1.0.3_linux_amd64.tar.gz":   sumA,
		"shortx_1.0.3_darwin_arm64.tar.gz":  strings.ToLower(sumB),
		"shortx_1.0.3_windows_amd64.tar.gz": sumC,
		"shortx_1.0.3_linux_arm64.tar.gz":   sumD,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseChecksums = %v, want %v", got, want)
	}
}

func TestPickAsset(t *testing.T) {
	rel := &releaseInfo{
		TagName: "v1.2.3",
		Assets: []releaseAsset{
			{Name: "checksums.txt", URL: "u0"},
			{Name: "shortx_1.2.3_linux_amd64.tar.gz", URL: "u1"},
			{Name: "shortx_1.2.3_linux_arm64.tar.gz", URL: "u2"},
			{Name: "shortx_1.2.3_windows_amd64.tar.gz", URL: "u3"},
			{Name: "shortx_1.2.3_darwin_arm64.tar.gz", URL: "u4"},
		},
	}
	cases := []struct {
		goos, goarch string
		wantURL      string
	}{
		{"linux", "amd64", "u1"},
		{"linux", "arm64", "u2"},
		{"windows", "amd64", "u3"},
		{"darwin", "arm64", "u4"},
	}
	for _, tc := range cases {
		a, err := pickAsset(rel, tc.goos, tc.goarch)
		if err != nil {
			t.Errorf("pickAsset(%s/%s): %v", tc.goos, tc.goarch, err)
			continue
		}
		if a.URL != tc.wantURL {
			t.Errorf("pickAsset(%s/%s) = %q, want %q", tc.goos, tc.goarch, a.URL, tc.wantURL)
		}
	}
	if _, err := pickAsset(rel, "freebsd", "amd64"); err == nil || !strings.Contains(err.Error(), "no binary for freebsd/amd64") {
		t.Errorf("pickAsset(freebsd/amd64) error = %v", err)
	}
}

func TestVerifyChecksum(t *testing.T) {
	data := []byte("payload")
	sums := map[string]string{"shortx_1.0.3_linux_amd64.tar.gz": sha256Hex(data)}
	if err := verifyChecksum(data, sums, "shortx_1.0.3_linux_amd64.tar.gz"); err != nil {
		t.Errorf("verifyChecksum: %v", err)
	}
	if err := verifyChecksum([]byte("tampered"), sums, "shortx_1.0.3_linux_amd64.tar.gz"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("expected checksum mismatch, got %v", err)
	}
	if err := verifyChecksum(data, sums, "missing.tar.gz"); err == nil || !strings.Contains(err.Error(), "no entry") {
		t.Errorf("expected missing entry error, got %v", err)
	}
}

func TestExtractBinary(t *testing.T) {
	archive := makeArchive(t, map[string]string{
		"shortx_9.9.9_linux_amd64/README.md": "readme",
		"shortx_9.9.9_linux_amd64/shortx":    "binary-linux",
	})
	var out bytes.Buffer
	if err := extractBinary(archive, "linux", &out); err != nil {
		t.Fatalf("extractBinary linux: %v", err)
	}
	if out.String() != "binary-linux" {
		t.Errorf("linux binary = %q", out.String())
	}

	// A linux archive has no shortx.exe for Windows.
	out.Reset()
	if err := extractBinary(archive, "windows", &out); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected not found for windows binary, got %v", err)
	}

	winArchive := makeArchive(t, map[string]string{
		"shortx_9.9.9_windows_amd64/shortx.exe": "binary-windows",
		"shortx_9.9.9_windows_amd64/README.md":  "readme",
	})
	if err := extractBinary(winArchive, "windows", &out); err != nil {
		t.Fatalf("extractBinary windows: %v", err)
	}
	if out.String() != "binary-windows" {
		t.Errorf("windows binary = %q", out.String())
	}

	if err := extractBinary([]byte("not gzip"), "linux", &out); err == nil {
		t.Error("expected error for corrupt archive")
	}
	empty := makeArchive(t, map[string]string{"shortx/README.md": "readme"})
	if err := extractBinary(empty, "linux", &out); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected not found error, got %v", err)
	}
}

func TestUpdateEndToEnd(t *testing.T) {
	f := &fakeRelease{
		tag:           "v9.9.9",
		binaryContent: "new-binary-v9.9.9",
		htmlURL:       "https://github.com/zapstiko/shortx/releases/tag/v9.9.9",
	}
	srv := newFakeReleaseServer(t, f)
	dir := resolvedTempDir(t)
	exe := writeFakeExe(t, dir, "shortx", "old-binary")

	var out bytes.Buffer
	res, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3",
		APIURL:         srv.URL + "/releases/latest",
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: exe,
		Stdout:         &out,
	})
	if err != nil {
		t.Fatalf("Update: %v\n%s", err, out.String())
	}
	if !res.Updated || res.From != "1.0.3" || res.To != "v9.9.9" || res.Path != exe || res.ReleaseURL != f.htmlURL {
		t.Errorf("result = %+v", res)
	}

	gotExe, err := os.ReadFile(exe)
	if err != nil || string(gotExe) != "new-binary-v9.9.9" {
		t.Errorf("installed binary = %q (err=%v), want new-binary-v9.9.9", gotExe, err)
	}
	gotOld, err := os.ReadFile(exe + ".old")
	if err != nil || string(gotOld) != "old-binary" {
		t.Errorf("backup binary = %q (err=%v), want old-binary", gotOld, err)
	}
	fi, err := os.Stat(exe)
	if err != nil {
		t.Fatalf("stat exe: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o100 == 0 {
		t.Errorf("installed binary is not executable: %v", fi.Mode())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		// Only the binary and its .old backup should remain; no temp files.
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("unexpected files left in %s: %v", dir, names)
	}

	log := out.String()
	for _, want := range []string{
		"[update] current version: v1.0.3",
		"[update] latest release: v9.9.9",
		"[update] downloading shortx_9.9.9_linux_amd64.tar.gz",
		"[update] checksum verified (sha256)",
		"[update] updated " + exe + ": v1.0.3 -> v9.9.9",
		"[update] previous binary saved as " + exe + ".old",
		"[update] release notes: " + f.htmlURL,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("output missing %q:\n%s", want, log)
		}
	}
	if f.apiCalls.Load() != 1 {
		t.Errorf("API calls = %d, want 1", f.apiCalls.Load())
	}
}

func TestUpdateAlreadyUpToDate(t *testing.T) {
	f := &fakeRelease{tag: "v9.9.9", binaryContent: "new"}
	srv := newFakeReleaseServer(t, f)
	dir := t.TempDir()
	exe := writeFakeExe(t, dir, "shortx", "old-binary")

	for _, current := range []string{"9.9.9", "v9.9.9"} {
		var out bytes.Buffer
		res, err := Update(context.Background(), Options{
			CurrentVersion: current,
			APIURL:         srv.URL + "/releases/latest",
			GOOS:           "linux",
			GOARCH:         "amd64",
			ExecutablePath: exe,
			Stdout:         &out,
		})
		if err != nil {
			t.Fatalf("Update(%s): %v", current, err)
		}
		if res.Updated {
			t.Errorf("Update(%s): unexpectedly updated", current)
		}
		if !strings.Contains(out.String(), "already up to date") {
			t.Errorf("Update(%s): output = %q", current, out.String())
		}
	}
	if f.downloads.Load() != 0 {
		t.Errorf("downloads = %d, want 0 when already up to date", f.downloads.Load())
	}
	if got, _ := os.ReadFile(exe); string(got) != "old-binary" {
		t.Errorf("binary modified: %q", got)
	}
	if _, err := os.Stat(exe + ".old"); !os.IsNotExist(err) {
		t.Errorf("unexpected .old backup created")
	}
}

func TestUpdateReplacesNewerBuild(t *testing.T) {
	// A go-install build from the Go module proxy cache can report a newer
	// version (e.g. v1.0.6) than the latest GitHub release (v1.0.0).
	// "shortx --update" must converge to the latest release in that case too.
	f := &fakeRelease{
		tag:           "v1.0.0",
		binaryContent: "release-binary-v1.0.0",
		htmlURL:       "https://github.com/zapstiko/shortx/releases/tag/v1.0.0",
	}
	srv := newFakeReleaseServer(t, f)
	dir := resolvedTempDir(t)
	exe := writeFakeExe(t, dir, "shortx", "go-install-binary-v1.0.6")

	var out bytes.Buffer
	res, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.6",
		APIURL:         srv.URL + "/releases/latest",
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: exe,
		Stdout:         &out,
	})
	if err != nil {
		t.Fatalf("Update: %v\n%s", err, out.String())
	}
	if !res.Updated || res.From != "1.0.6" || res.To != "v1.0.0" {
		t.Errorf("result = %+v", res)
	}
	if got, _ := os.ReadFile(exe); string(got) != "release-binary-v1.0.0" {
		t.Errorf("binary = %q, want release-binary-v1.0.0", got)
	}
	if got, _ := os.ReadFile(exe + ".old"); string(got) != "go-install-binary-v1.0.6" {
		t.Errorf("backup = %q, want go-install-binary-v1.0.6", got)
	}
	log := out.String()
	for _, want := range []string{
		"[update] current version: v1.0.6",
		"[update] latest release: v1.0.0",
		"[update] installed version v1.0.6 is newer than the latest GitHub release v1.0.0; replacing it with the release build",
		"[update] checksum verified (sha256)",
		"[update] updated " + exe + ": v1.0.6 -> v1.0.0",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("output missing %q:\n%s", want, log)
		}
	}
	if f.downloads.Load() == 0 {
		t.Error("expected release archive to be downloaded")
	}
}

func TestUpdateChecksumMismatch(t *testing.T) {
	f := &fakeRelease{
		tag:           "v9.9.9",
		binaryContent: "new",
		checksum:      strings.Repeat("0", 64),
	}
	srv := newFakeReleaseServer(t, f)
	dir := t.TempDir()
	exe := writeFakeExe(t, dir, "shortx", "old-binary")

	var out bytes.Buffer
	_, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3",
		APIURL:         srv.URL + "/releases/latest",
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecutablePath: exe,
		Stdout:         &out,
	})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old-binary" {
		t.Errorf("binary modified despite checksum mismatch: %q", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

func TestUpdateMissingChecksumsOrAsset(t *testing.T) {
	dir := t.TempDir()
	exe := writeFakeExe(t, dir, "shortx", "old-binary")

	f1 := &fakeRelease{tag: "v9.9.9", binaryContent: "new", omitChecksums: true}
	srv1 := newFakeReleaseServer(t, f1)
	_, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3", APIURL: srv1.URL + "/releases/latest",
		GOOS: "linux", GOARCH: "amd64", ExecutablePath: exe, Stdout: &bytes.Buffer{},
	})
	if err == nil || !strings.Contains(err.Error(), "checksums.txt") {
		t.Errorf("expected missing checksums error, got %v", err)
	}

	f2 := &fakeRelease{tag: "v9.9.9", binaryContent: "new", omitAsset: true}
	srv2 := newFakeReleaseServer(t, f2)
	_, err = Update(context.Background(), Options{
		CurrentVersion: "1.0.3", APIURL: srv2.URL + "/releases/latest",
		GOOS: "linux", GOARCH: "amd64", ExecutablePath: exe, Stdout: &bytes.Buffer{},
	})
	if err == nil || !strings.Contains(err.Error(), "no binary for linux/amd64") {
		t.Errorf("expected missing asset error, got %v", err)
	}

	if got, _ := os.ReadFile(exe); string(got) != "old-binary" {
		t.Errorf("binary modified on failed update: %q", got)
	}
}

func TestUpdateBadArchive(t *testing.T) {
	// checksums.txt matches the archive, but the archive lacks the binary.
	ver := "9.9.9"
	archive := makeArchive(t, map[string]string{
		"shortx_" + ver + "_linux_amd64/README.md": "readme",
	})
	assetName := "shortx_" + ver + "_linux_amd64.tar.gz"
	sum := sha256Hex(archive)

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v%s","assets":[
			{"name":%q,"browser_download_url":%q},
			{"name":"checksums.txt","browser_download_url":%q}]}`,
			ver, assetName, srv.URL+"/a", srv.URL+"/c")
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(archive) })
	mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", sum, assetName)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	exe := writeFakeExe(t, dir, "shortx", "old-binary")
	_, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3", APIURL: srv.URL + "/releases/latest",
		GOOS: "linux", GOARCH: "amd64", ExecutablePath: exe, Stdout: &bytes.Buffer{},
	})
	if err == nil || !strings.Contains(err.Error(), "not found in release archive") {
		t.Fatalf("expected archive error, got %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old-binary" {
		t.Errorf("binary modified: %q", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

func TestUpdateAPIErrors(t *testing.T) {
	cases := []struct {
		status int
		body   string
		header map[string]string
		want   string
	}{
		{http.StatusForbidden, `{"message":"API rate limit exceeded"}`, map[string]string{"X-RateLimit-Remaining": "0"}, "rate limit"},
		{http.StatusForbidden, `{"message":"Forbidden"}`, nil, "denied"},
		{http.StatusNotFound, `{"message":"Not Found"}`, nil, "no published release"},
		{http.StatusInternalServerError, `oops`, nil, "HTTP 500"},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range tc.header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		_, err := Update(context.Background(), Options{
			CurrentVersion: "1.0.3", APIURL: srv.URL, GOOS: "linux", GOARCH: "amd64",
			ExecutablePath: filepath.Join(t.TempDir(), "shortx"), Stdout: &bytes.Buffer{},
		})
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("status %d: error = %v, want substring %q", tc.status, err, tc.want)
		}
	}
}

func TestUpdateTokenHandling(t *testing.T) {
	f := &fakeRelease{tag: "v9.9.9", binaryContent: "new", wantToken: "sekret"}
	srv := newFakeReleaseServer(t, f)
	dir := t.TempDir()
	exe := writeFakeExe(t, dir, "shortx", "old")

	// Explicit token option.
	if _, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3", APIURL: srv.URL + "/releases/latest",
		GOOS: "linux", GOARCH: "amd64", ExecutablePath: exe, Token: "sekret", Stdout: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("Update with explicit token: %v", err)
	}

	// Token from environment.
	exe2 := writeFakeExe(t, t.TempDir(), "shortx", "old")
	t.Setenv("GITHUB_TOKEN", "sekret")
	if _, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3", APIURL: srv.URL + "/releases/latest",
		GOOS: "linux", GOARCH: "amd64", ExecutablePath: exe2, Stdout: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("Update with env token: %v", err)
	}
}

func TestUpdateWindowsBinary(t *testing.T) {
	f := &fakeRelease{tag: "v9.9.9", goos: "windows", goarch: "amd64", binaryContent: "windows-new"}
	srv := newFakeReleaseServer(t, f)
	dir := t.TempDir()
	exe := writeFakeExe(t, dir, "shortx.exe", "windows-old")

	var out bytes.Buffer
	res, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.2", APIURL: srv.URL + "/releases/latest",
		GOOS: "windows", GOARCH: "amd64", ExecutablePath: exe, Stdout: &out,
	})
	if err != nil {
		t.Fatalf("Update windows: %v\n%s", err, out.String())
	}
	if !res.Updated {
		t.Errorf("result = %+v", res)
	}
	if got, _ := os.ReadFile(exe); string(got) != "windows-new" {
		t.Errorf("binary = %q, want windows-new", got)
	}
	if got, _ := os.ReadFile(exe + ".old"); string(got) != "windows-old" {
		t.Errorf("backup = %q, want windows-old", got)
	}
}

func TestUpdatePreservesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup requires privileges on Windows")
	}
	f := &fakeRelease{tag: "v9.9.9", binaryContent: "new-binary"}
	srv := newFakeReleaseServer(t, f)

	dir := resolvedTempDir(t)
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realExe := writeFakeExe(t, realDir, "shortx", "old-binary")
	linkPath := filepath.Join(dir, "shortx")
	if err := os.Symlink(realExe, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	res, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3", APIURL: srv.URL + "/releases/latest",
		GOOS: "linux", GOARCH: "amd64", ExecutablePath: linkPath, Stdout: &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("Update via symlink: %v", err)
	}
	if res.Path != realExe {
		t.Errorf("result path = %q, want resolved %q", res.Path, realExe)
	}
	if fi, err := os.Lstat(linkPath); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink was replaced instead of its target")
	}
	if got, _ := os.ReadFile(realExe); string(got) != "new-binary" {
		t.Errorf("target binary = %q, want new-binary", got)
	}
	if got, _ := os.ReadFile(realExe + ".old"); string(got) != "old-binary" {
		t.Errorf("backup = %q, want old-binary", got)
	}
}

func TestUpdateUnwritableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions are not enforced for this user/platform")
	}
	f := &fakeRelease{tag: "v9.9.9", binaryContent: "new"}
	srv := newFakeReleaseServer(t, f)

	dir := t.TempDir()
	exe := writeFakeExe(t, dir, "shortx", "old-binary")
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	_, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3", APIURL: srv.URL + "/releases/latest",
		GOOS: "linux", GOARCH: "amd64", ExecutablePath: exe, Stdout: &bytes.Buffer{},
	})
	if err == nil || !strings.Contains(err.Error(), "write permission") {
		t.Fatalf("expected write permission error, got %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old-binary" {
		t.Errorf("binary modified: %q", got)
	}
}

func TestBuildClientProxyNormalization(t *testing.T) {
	for _, raw := range []string{"127.0.0.1:8080", "http://127.0.0.1:8080", "socks5://127.0.0.1:1080"} {
		if _, err := buildClient(Options{ProxyURL: raw}); err != nil {
			t.Errorf("buildClient(ProxyURL=%q): %v", raw, err)
		}
	}
	for _, raw := range []string{"not a url", "http://", "ftp://127.0.0.1:21"} {
		if _, err := buildClient(Options{ProxyURL: raw}); err == nil {
			t.Errorf("buildClient(ProxyURL=%q): expected error", raw)
		}
	}
}

func TestFetchProxyCAFromProxy(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ShortX Test Proxy CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	// Proxy serving the CA at http://burp/cert.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Hostname() == "burp" && r.URL.Path == "/cert" {
			_, _ = w.Write(caDER)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	if ca := fetchProxyCA(&http.Transport{Proxy: http.ProxyURL(pu)}); ca == nil || ca.Subject.CommonName != "ShortX Test Proxy CA" {
		t.Errorf("fetchProxyCA through CA-serving proxy = %v, want test CA", ca)
	}

	// Proxy that does not serve a CA certificate.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer plain.Close()
	pu2, _ := url.Parse(plain.URL)
	if ca := fetchProxyCA(&http.Transport{Proxy: http.ProxyURL(pu2)}); ca != nil {
		t.Errorf("fetchProxyCA through plain proxy = %v, want nil", ca)
	}
}

func TestUpdateInvalidProxy(t *testing.T) {
	_, err := Update(context.Background(), Options{
		CurrentVersion: "1.0.3", APIURL: "http://127.0.0.1:1/", ProxyURL: "not a url",
		Stdout: &bytes.Buffer{},
	})
	if err == nil || !strings.Contains(err.Error(), "invalid proxy URL") {
		t.Errorf("expected invalid proxy error, got %v", err)
	}
}
