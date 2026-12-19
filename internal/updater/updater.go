// Package updater implements ShortX self-update from GitHub releases.
//
// Update checks the latest release of zapstiko/shortx, picks the archive for
// the current OS/architecture, downloads it together with checksums.txt,
// verifies the SHA-256 digest, extracts the binary and atomically replaces the
// running executable (keeping the previous binary as "<executable>.old").
package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultAPIURL is the GitHub "latest release" endpoint for ShortX.
	DefaultAPIURL = "https://api.github.com/repos/zapstiko/shortx/releases/latest"

	binaryBase       = "shortx"
	maxAssetBytes    = 256 << 20
	maxChecksumBytes = 1 << 20
)

type releaseAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

type releaseInfo struct {
	TagName string         `json:"tag_name"`
	HTMLURL string         `json:"html_url"`
	Assets  []releaseAsset `json:"assets"`
}

// Options controls an update run. Zero values select sensible defaults: the
// real GitHub API, the current platform, the running executable and stdout.
type Options struct {
	// CurrentVersion is the running ShortX version (with or without "v").
	CurrentVersion string
	// APIURL overrides the GitHub latest-release endpoint (used by tests).
	APIURL string
	// GOOS and GOARCH select the release asset; they default to runtime values.
	GOOS   string
	GOARCH string
	// ExecutablePath is the binary to replace; it defaults to the running
	// executable. Symlinks are resolved so the real file is updated.
	ExecutablePath string
	// ProxyURL is an optional HTTP(S)/SOCKS proxy used for API and downloads.
	ProxyURL string
	// HTTPClient overrides the HTTP client (used by tests).
	HTTPClient *http.Client
	// Stdout receives progress messages; defaults to os.Stdout.
	Stdout io.Writer
	// UserAgent sent to GitHub; defaults to "ShortX-Updater/<version>".
	UserAgent string
	// Token authenticates GitHub API requests; defaults to GITHUB_TOKEN or
	// GH_TOKEN from the environment.
	Token string
}

// Result describes the outcome of an update check.
type Result struct {
	Updated    bool
	From       string
	To         string
	ReleaseURL string
	Path       string
}

// Update checks for a newer release and, when available, installs it over the
// binary at Options.ExecutablePath.
func Update(ctx context.Context, opts Options) (Result, error) {
	if opts.APIURL == "" {
		opts.APIURL = DefaultAPIURL
	}
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.GOARCH == "" {
		opts.GOARCH = runtime.GOARCH
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "ShortX-Updater/" + strings.TrimPrefix(opts.CurrentVersion, "v")
	}
	if opts.Token == "" {
		opts.Token = firstNonEmptyEnv("GITHUB_TOKEN", "GH_TOKEN")
	}

	res := Result{From: opts.CurrentVersion, Path: opts.ExecutablePath}
	out := opts.Stdout
	fmt.Fprintf(out, "[update] current version: %s\n", versionLabel(opts.CurrentVersion))

	client, err := buildClient(opts)
	if err != nil {
		return res, err
	}

	rel, err := fetchLatest(ctx, client, opts)
	if err != nil {
		return res, err
	}
	res.To = rel.TagName
	res.ReleaseURL = rel.HTMLURL
	fmt.Fprintf(out, "[update] latest release: %s\n", rel.TagName)

	switch cmp := compareVersions(rel.TagName, opts.CurrentVersion); {
	case cmp == 0:
		fmt.Fprintf(out, "[update] already up to date (%s is the latest release)\n", rel.TagName)
		return res, nil
	case cmp < 0:
		// The running binary is newer than the latest GitHub release, for
		// example a build fetched from the Go module proxy cache or a local
		// development build. --update is an explicit request for the latest
		// release, so replace it with the official release binary.
		fmt.Fprintf(out, "[update] installed version %s is newer than the latest GitHub release %s; replacing it with the release build\n",
			versionLabel(opts.CurrentVersion), rel.TagName)
	}

	asset, err := pickAsset(rel, opts.GOOS, opts.GOARCH)
	if err != nil {
		return res, err
	}
	sumsAsset, ok := findAsset(rel, "checksums.txt")
	if !ok {
		return res, fmt.Errorf("release %s has no checksums.txt asset; refusing to update without checksum verification", rel.TagName)
	}
	sumsData, err := download(ctx, client, opts, sumsAsset.URL, maxChecksumBytes)
	if err != nil {
		return res, fmt.Errorf("downloading checksums.txt: %w", err)
	}
	sums := parseChecksums(sumsData)

	fmt.Fprintf(out, "[update] downloading %s%s\n", asset.Name, sizeLabel(asset.Size))
	archive, err := download(ctx, client, opts, asset.URL, maxAssetBytes)
	if err != nil {
		return res, fmt.Errorf("downloading %s: %w", asset.Name, err)
	}
	if err := verifyChecksum(archive, sums, asset.Name); err != nil {
		return res, err
	}
	fmt.Fprintf(out, "[update] checksum verified (sha256)\n")

	exePath := opts.ExecutablePath
	if exePath == "" {
		exePath, err = os.Executable()
		if err != nil {
			return res, fmt.Errorf("locating current executable: %w", err)
		}
	}
	resolved, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		return res, fmt.Errorf("resolving executable path %s: %w", exePath, err)
	}
	exePath = resolved
	res.Path = exePath

	// Extract next to the target binary so the final rename stays on the same
	// filesystem and is therefore atomic.
	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, ".shortx-update-*")
	if err != nil {
		return res, fmt.Errorf("creating temporary file in %s (write permission is required to update the installed binary): %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := extractBinary(archive, opts.GOOS, tmp); err != nil {
		_ = tmp.Close()
		return res, err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return res, err
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}

	if err := installBinary(tmpName, exePath); err != nil {
		return res, err
	}
	cleanup = false // the temporary file has been renamed into place

	res.Updated = true
	fmt.Fprintf(out, "[update] updated %s: %s -> %s\n", exePath, versionLabel(opts.CurrentVersion), rel.TagName)
	fmt.Fprintf(out, "[update] previous binary saved as %s\n", exePath+".old")
	if rel.HTMLURL != "" {
		fmt.Fprintf(out, "[update] release notes: %s\n", rel.HTMLURL)
	}
	return res, nil
}

func versionLabel(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "unknown"
	}
	if strings.HasPrefix(strings.ToLower(v), "v") {
		return v
	}
	return "v" + v
}

func sizeLabel(n int64) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(" (%.1f MB)", float64(n)/(1024*1024))
}

func buildClient(opts Options) (*http.Client, error) {
	if opts.HTTPClient != nil {
		return opts.HTTPClient, nil
	}
	proxy := http.ProxyFromEnvironment
	if opts.ProxyURL != "" {
		raw := strings.TrimSpace(opts.ProxyURL)
		if !strings.Contains(raw, "://") {
			raw = "http://" + strings.TrimPrefix(raw, "//")
		}
		pu, err := url.Parse(raw)
		if err != nil || pu.Host == "" {
			return nil, fmt.Errorf("invalid proxy URL %q", opts.ProxyURL)
		}
		switch strings.ToLower(pu.Scheme) {
		case "http", "https", "socks5":
		case "socks5h":
			pu.Scheme = "socks5" // alias; host names are resolved through the proxy
		default:
			return nil, fmt.Errorf("invalid proxy URL %q: unsupported scheme %q", opts.ProxyURL, pu.Scheme)
		}
		proxy = http.ProxyURL(pu)
	}
	transport := &http.Transport{
		Proxy:             proxy,
		ForceAttemptHTTP2: true,
	}
	// Trust an interception proxy's CA certificate when it serves one at Burp
	// Suite's well-known URL (http://burp/cert), so HTTPS update checks work
	// through Burp without extra configuration.
	if opts.ProxyURL != "" {
		if ca := fetchProxyCA(transport); ca != nil {
			roots, err := x509.SystemCertPool()
			if err != nil || roots == nil {
				roots = x509.NewCertPool()
			}
			roots.AddCert(ca)
			transport.TLSClientConfig = &tls.Config{RootCAs: roots}
		}
	}
	return &http.Client{Timeout: 2 * time.Minute, Transport: transport}, nil
}

// fetchProxyCA requests the proxy's interception CA from http://burp/cert
// through the proxy. It returns nil when no valid CA certificate is served.
func fetchProxyCA(transport *http.Transport) *x509.Certificate {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://burp/cert", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "ShortX-Updater")
	hc := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil
	}
	if cert, err := x509.ParseCertificate(data); err == nil && cert.IsCA {
		return cert
	}
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil && cert.IsCA {
			return cert
		}
	}
	return nil
}

func fetchLatest(ctx context.Context, client *http.Client, opts Options) (*releaseInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.APIURL, nil)
	if err != nil {
		return nil, fmt.Errorf("building release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", opts.UserAgent)
	if opts.Token != "" {
		req.Header.Set("Authorization", "Bearer "+opts.Token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contacting GitHub: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusForbidden:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		msg := strings.ToLower(string(body))
		if resp.Header.Get("X-RateLimit-Remaining") == "0" || strings.Contains(msg, "rate limit") {
			return nil, fmt.Errorf("GitHub API rate limit exceeded; set GITHUB_TOKEN or GH_TOKEN and retry")
		}
		return nil, fmt.Errorf("GitHub API denied the request (HTTP 403)")
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("no published release found (HTTP 404 from %s)", opts.APIURL)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	var rel releaseInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("decoding release metadata: %w", err)
	}
	if rel.TagName == "" {
		return nil, fmt.Errorf("release metadata has no tag name")
	}
	return &rel, nil
}

func download(ctx context.Context, client *http.Client, opts Options, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", opts.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download exceeds the %d MB limit", limit>>20)
	}
	return data, nil
}

func findAsset(rel *releaseInfo, name string) (*releaseAsset, bool) {
	for i := range rel.Assets {
		if rel.Assets[i].Name == name {
			return &rel.Assets[i], true
		}
	}
	return nil, false
}

// pickAsset selects the release archive for the given OS/architecture. Release
// archives are named shortx_<version>_<goos>_<goarch>.tar.gz.
func pickAsset(rel *releaseInfo, goos, goarch string) (releaseAsset, error) {
	ver := strings.TrimPrefix(rel.TagName, "v")
	want := fmt.Sprintf("%s_%s_%s_%s.tar.gz", binaryBase, ver, goos, goarch)
	if a, ok := findAsset(rel, want); ok {
		return *a, nil
	}
	// Fallback: tolerate a tag whose spelling differs slightly from the
	// version embedded in the asset name.
	suffix := fmt.Sprintf("_%s_%s.tar.gz", goos, goarch)
	for _, a := range rel.Assets {
		if strings.HasPrefix(a.Name, binaryBase+"_") && strings.HasSuffix(a.Name, suffix) {
			return a, nil
		}
	}
	return releaseAsset{}, fmt.Errorf("release %s has no binary for %s/%s (expected %s)", rel.TagName, goos, goarch, want)
}

// parseChecksums parses sha256sum-style output ("<hex>  <file>"), tolerating
// the "./" or "*" prefixes produced by different checksum tools.
func parseChecksums(data []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 2 || len(fields[0]) != 64 {
			continue
		}
		sum := strings.ToLower(fields[0])
		if _, err := hex.DecodeString(sum); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.ReplaceAll(name, "\\", "/")
		name = strings.TrimPrefix(name, "./")
		name = path.Base(name)
		if name == "" || name == "." || name == "/" {
			continue
		}
		out[name] = sum
	}
	return out
}

func verifyChecksum(data []byte, sums map[string]string, name string) error {
	expected, ok := sums[name]
	if !ok {
		return fmt.Errorf("checksums.txt has no entry for %s; refusing to update", name)
	}
	sum := sha256.Sum256(data)
	if actual := hex.EncodeToString(sum[:]); actual != expected {
		return fmt.Errorf("checksum mismatch for %s (expected %s, got %s); refusing to update", name, expected, actual)
	}
	return nil
}

// extractBinary writes the ShortX executable from the .tar.gz release archive
// to dst. Entries are matched by base name so archive paths cannot influence
// where anything is written.
func extractBinary(archive []byte, goos string, dst io.Writer) error {
	want := binaryBase
	if goos == "windows" {
		want += ".exe"
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("reading release archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading release archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if path.Base(hdr.Name) != want {
			continue
		}
		if _, err := io.Copy(dst, io.LimitReader(tr, maxAssetBytes)); err != nil {
			return fmt.Errorf("extracting %s: %w", want, err)
		}
		return nil
	}
	return fmt.Errorf("binary %q not found in release archive", want)
}

// installBinary swaps the freshly extracted binary into place, keeping the old
// binary as "<exePath>.old" so a broken update can be rolled back by hand.
func installBinary(newPath, exePath string) error {
	oldPath := exePath + ".old"
	if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing previous backup %s: %w", oldPath, err)
	}
	if err := os.Rename(exePath, oldPath); err != nil {
		return fmt.Errorf("backing up current binary %s (write permission required): %w", exePath, err)
	}
	if err := os.Rename(newPath, exePath); err != nil {
		if rollbackErr := os.Rename(oldPath, exePath); rollbackErr != nil {
			return fmt.Errorf("installing update (rollback also failed: %v): %w", rollbackErr, err)
		}
		return fmt.Errorf("installing update: %w", err)
	}
	if err := os.Chmod(exePath, 0o755); err != nil {
		return fmt.Errorf("setting executable permissions on %s: %w", exePath, err)
	}
	return nil
}

// compareVersions compares two dotted versions (with or without a leading
// "v"); pre-release and build metadata suffixes are ignored. It returns -1, 0
// or 1 when a is older than, equal to, or newer than b.
func compareVersions(a, b string) int {
	pa := semverParts(a)
	pb := semverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func semverParts(v string) [3]int {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(strings.TrimSpace(parts[i]))
		out[i] = n
	}
	return out
}

func firstNonEmptyEnv(keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return ""
}
