package scanner

import (
	"context"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
)

// dirRef is a discovered directory queued for recursive scanning.
type dirRef struct {
	display string // human readable name used for relative paths
	escaped string // URL-escaped path segment
}

// dirScan holds the state for enumerating one directory.
type dirScan struct {
	s       *Scanner
	target  string // canonical base URL of the target
	dirURL  string // absolute URL of this directory, always ends with "/"
	relDir  string // path relative to the target: "" for root, "dir/" otherwise
	dirPath string // "/" for root, "/dir/" otherwise
	det     *Detection
	depth   int

	mu      sync.Mutex
	seen    map[string]bool
	dirs    []dirRef
	emitted atomic.Int64

	// Long-name resolution state.
	acMu     sync.Mutex
	acMode   string
	negMu    sync.Mutex
	negByExt map[string]map[int]bool
	tested   map[string]bool
}

func newDirScan(s *Scanner, target, dirURL, relDir string, det *Detection, depth int) *dirScan {
	return &dirScan{
		s:       s,
		target:  target,
		dirURL:  dirURL,
		relDir:  relDir,
		dirPath: "/" + relDir,
		det:     det,
		depth:   depth,
		seen:    make(map[string]bool),
		tested:  make(map[string]bool),
	}
}

func (d *dirScan) hit(ctx context.Context, probeURL string) bool {
	res, err := d.s.client.do(ctx, d.det.Method, probeURL)
	return err == nil && res.Status == d.det.Pos
}

// isNeg reports whether the probe behaved like a non-matching / non-existent
// URL. Transport errors are also treated as "not found" so a flaky request can
// never create a false positive.
func (d *dirScan) isNeg(ctx context.Context, probeURL string) bool {
	res, err := d.s.client.do(ctx, d.det.Method, probeURL)
	return err != nil || res.Status == d.det.Neg
}

// Candidate probe patterns for the filename part. Given the prefix "WEB" and
// tilde "~1", the four probes are:
//
//	/WEB*~1*/    does any short name start with WEB and contain ~1?
//	/WEB~1*/     is WEB the complete short filename (followed by ~1)?
//	/WEB~1/      does the exact short name WEB~1 exist?
//	/WEB%3f*~1*/ is there at least one more character after WEB before ~1?
//
// ("%3f" is the URL-encoded '?' single-character wildcard.)
func (d *dirScan) patFileCandidate(prefix, tilde string) string {
	return d.dirURL + escapeName(prefix) + "*" + tilde + "*" + d.det.Suffix
}

func (d *dirScan) patFileFull(prefix, tilde string) string {
	return d.dirURL + escapeName(prefix) + tilde + "*" + d.det.Suffix
}

func (d *dirScan) patFileExact(prefix, tilde string) string {
	return d.dirURL + escapeName(prefix) + tilde + d.det.Suffix
}

func (d *dirScan) patFileDeeper(prefix, tilde string) string {
	return d.dirURL + escapeName(prefix) + "%3f*" + tilde + "*" + d.det.Suffix
}

// Candidate probe patterns for the extension part (ext always starts with
// "."), e.g. for file "WEB", tilde "~1" and ext ".C":
//
//	/WEB~1.C*/   does an extension starting with .C exist?
//	/WEB~1*.C/   full-extension confirmation probe
//	/WEB~1.C/    does the exact short name WEB~1.C exist?
//	/WEB~1.C%3f*/ is there at least one more character in the extension?
func (d *dirScan) patExtCandidate(file, tilde, ext string) string {
	return d.dirURL + escapeName(file) + tilde + escapeName(ext) + "*" + d.det.Suffix
}

func (d *dirScan) patExtFull(file, tilde, ext string) string {
	return d.dirURL + escapeName(file) + tilde + "*" + escapeName(ext) + d.det.Suffix
}

func (d *dirScan) patExtExact(file, tilde, ext string) string {
	return d.dirURL + escapeName(file) + tilde + escapeName(ext) + d.det.Suffix
}

func (d *dirScan) patExtDeeper(file, tilde, ext string) string {
	return d.dirURL + escapeName(file) + tilde + escapeName(ext) + "%3f*" + d.det.Suffix
}

// enumFile recursively enumerates filename parts for one tilde. Prefix holds
// the filename characters recovered so far (without the tilde or extension).
func (d *dirScan) enumFile(ctx context.Context, prefix, tilde string) {
	chars := d.det.FileChars[tilde]
	var wg sync.WaitGroup
	for _, ch := range chars {
		if ctx.Err() != nil {
			break
		}
		next := prefix + string(ch)
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.probeFile(ctx, next, tilde)
		}()
	}
	wg.Wait()
}

func (d *dirScan) probeFile(ctx context.Context, next, tilde string) {
	if ctx.Err() != nil {
		return
	}
	if !d.hit(ctx, d.patFileCandidate(next, tilde)) {
		return
	}

	// Is the filename part complete?
	if d.hit(ctx, d.patFileFull(next, tilde)) {
		if !d.isNeg(ctx, d.patFileExact(next, tilde)) {
			d.emit(ctx, next, tilde, "")
		}
		// Look for an extension (.ASP, .CON, ...).
		d.enumExt(ctx, next, tilde, ".")
	}

	// Short filename parts are at most 6 characters before the tilde.
	if len(next) < 6 && !d.isNeg(ctx, d.patFileDeeper(next, tilde)) {
		d.enumFile(ctx, next, tilde)
	}
}

// enumExt recursively enumerates extension parts for a completed filename.
// ext starts with "." and grows to at most 4 characters (dot + 3).
func (d *dirScan) enumExt(ctx context.Context, file, tilde, ext string) {
	chars := d.det.ExtChars[tilde]
	var wg sync.WaitGroup
	for _, ch := range chars {
		if ctx.Err() != nil {
			break
		}
		next := ext + string(ch)
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.probeExt(ctx, file, tilde, next)
		}()
	}
	wg.Wait()
}

func (d *dirScan) probeExt(ctx context.Context, file, tilde, ext string) {
	if ctx.Err() != nil {
		return
	}
	if !d.hit(ctx, d.patExtCandidate(file, tilde, ext)) {
		return
	}
	if d.hit(ctx, d.patExtFull(file, tilde, ext)) {
		if !d.isNeg(ctx, d.patExtExact(file, tilde, ext)) {
			d.emit(ctx, file, tilde, ext)
		}
	}
	if len(ext) < 4 && !d.isNeg(ctx, d.patExtDeeper(file, tilde, ext)) {
		d.enumExt(ctx, file, tilde, ext)
	}
}

// makePattern builds the human readable short name with uncertainty markers:
// a "?" is appended to the filename part when it hit the 6 character limit and
// to the extension when the extension hit 3 characters, because the real long
// name may continue beyond the visible characters.
func makePattern(file, tilde, ext string) (string, bool) {
	partial := false
	p := file
	if len(file) >= 6 {
		p += "?"
		partial = true
	}
	p += tilde
	if len(ext) >= 4 {
		p += ext + "?"
		partial = true
	} else {
		p += ext
	}
	return p, partial
}

func (d *dirScan) emit(ctx context.Context, file, tilde, ext string) {
	name := file + tilde + ext
	if !d.markSeen(name) {
		return
	}

	kind := d.classify(ctx, name)
	trailing := ""
	if kind == KindDir {
		trailing = "/"
	}

	pattern, partial := makePattern(file, tilde, ext)
	f := Finding{
		Target:   d.target,
		URL:      d.dirURL + escapeName(name) + trailing,
		Dir:      d.dirPath,
		Name:     name,
		Pattern:  pattern,
		Kind:     kind,
		Partial:  partial,
		Tilde:    tilde,
		FilePart: file,
		ExtPart:  ext,
	}

	// Try to recover the long filename from the wordlist.
	if d.s.index != nil {
		if full, ok := d.s.resolveName(ctx, d, file, ext); ok {
			f.Resolved = true
			f.FullName = full
			f.FullURL = d.dirURL + escapeName(full) + trailing
		}
	}

	// Flag sensitive file types (configuration, backups, credentials, ...).
	if sensitive, why := classifySensitive(&f); sensitive {
		f.Sensitive = true
		f.SensitiveReason = why
		d.s.sensitive.Add(1)
	}

	// Inspect the response of resolved files for accessible sensitive files,
	// stack traces, directory listings and similar interesting content.
	var alerts []Alert
	if f.Resolved && f.Kind == KindFile {
		alerts = d.s.inspectResolved(ctx, d, &f)
	}

	if kind == KindDir && !d.s.opts.NoRecurse && d.depth < d.s.opts.MaxDepth {
		ref := dirRef{display: name, escaped: escapeName(name)}
		if f.Resolved {
			ref = dirRef{display: f.FullName, escaped: escapeName(f.FullName)}
		}
		d.mu.Lock()
		d.dirs = append(d.dirs, ref)
		d.mu.Unlock()
	}

	d.emitted.Add(1)
	d.s.recordFinding(f)
	if d.s.events.OnFinding != nil {
		d.s.events.OnFinding(f)
	}
	for _, a := range alerts {
		d.s.recordAlert(a)
	}
}

func (d *dirScan) markSeen(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen[name] {
		return false
	}
	d.seen[name] = true
	return true
}

// classify makes a best-effort guess whether the discovered short name refers
// to a file or a directory. IIS normally answers a request for a directory
// without a trailing slash with a redirect to "<name>/"; files are served (or
// denied) directly.
func (d *dirScan) classify(ctx context.Context, name string) string {
	esc := escapeName(name)
	plainURL := d.dirURL + esc
	r1, err1 := d.s.client.do(ctx, "GET", plainURL)
	if err1 == nil {
		if isRedirectToDir(plainURL, r1) {
			return KindDir
		}
		switch r1.Status {
		case 200, 201, 202, 203, 204, 206, 403, 405, 500:
			return KindFile
		}
	}

	slashURL := plainURL + "/"
	r2, err2 := d.s.client.do(ctx, "GET", slashURL)
	if err2 == nil {
		if isRedirectToDir(slashURL, r2) {
			return KindDir
		}
		if (r2.Status == 200 || r2.Status == 403 || r2.Status == 301 || r2.Status == 302) &&
			(err1 != nil || r1.Status == 404 || r1.Status == 400 || r1.Status == 401) {
			return KindDir
		}
	}

	// Not-found style responses on both variants indicate a file.
	if err1 == nil && err2 == nil && isNotFound(r1.Status) && isNotFound(r2.Status) {
		return KindFile
	}
	// Ambiguous (often 401 on protected sites): fall back to the probe suffix.
	if d.det.Suffix == "/" {
		return KindDir
	}
	return KindFile
}

func isNotFound(status int) bool {
	return status == 400 || status == 404
}

func isRedirectStatus(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// isRedirectToDir reports whether res is a redirect from reqURL to the same
// path with a trailing slash (the classic IIS directory canonicalisation).
func isRedirectToDir(reqURL string, res *httpResult) bool {
	if !isRedirectStatus(res.Status) || res.Location == "" {
		return false
	}
	base, err := url.Parse(reqURL)
	if err != nil {
		return false
	}
	ref, err := url.Parse(res.Location)
	if err != nil {
		return false
	}
	target := base.ResolveReference(ref)
	if !strings.EqualFold(target.Host, base.Host) {
		return false
	}
	if !strings.HasSuffix(target.Path, "/") {
		return false
	}
	want := strings.TrimSuffix(base.Path, "/") + "/"
	return strings.EqualFold(path.Clean(target.Path), path.Clean(want))
}
