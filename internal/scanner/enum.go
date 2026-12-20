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

	// Differential controls for enumeration probes.
	negProbeMu sync.Mutex
	negProbe   map[string]*responseFingerprint

	// Long-name resolution state.
	acMu           sync.Mutex
	acMode         string
	negMu          sync.Mutex
	statusNegByExt map[string][]*responseFingerprint
	methodNegByExt map[string][]*responseFingerprint
	tested         map[string]candidateVerdict
}

func newDirScan(s *Scanner, target, dirURL, relDir string, det *Detection, depth int) *dirScan {
	return &dirScan{
		s:              s,
		target:         target,
		dirURL:         dirURL,
		relDir:         relDir,
		dirPath:        "/" + relDir,
		det:            det,
		depth:          depth,
		seen:           make(map[string]bool),
		negProbe:       make(map[string]*responseFingerprint),
		statusNegByExt: make(map[string][]*responseFingerprint),
		methodNegByExt: make(map[string][]*responseFingerprint),
		tested:         make(map[string]candidateVerdict),
	}
}

func (d *dirScan) probe(ctx context.Context, probeURL string) (*httpResult, *responseFingerprint, error) {
	res, err := d.s.client.do(ctx, d.det.Method, probeURL)
	if err != nil {
		return nil, nil, err
	}
	return res, fingerprintResponse(res, probeURL), nil
}

// tildeNegativeControl returns the fingerprint of a known non-existent
// candidate with the same tilde and a random 6-character prefix. Detection
// normally captures this during tilde confirmation; this lazily fills it in
// for detections constructed manually.
func (d *dirScan) tildeNegativeControl(ctx context.Context, tilde string) *responseFingerprint {
	if d.det != nil && d.det.tildeNeg != nil {
		if fp, ok := d.det.tildeNeg[tilde]; ok && fp != nil {
			return fp
		}
	}
	d.negProbeMu.Lock()
	if fp, ok := d.negProbe[tilde]; ok {
		d.negProbeMu.Unlock()
		return fp
	}
	d.negProbeMu.Unlock()

	token, err := randomToken(6)
	if err != nil || len(token) < 6 {
		token = "QXZ9K2"
	}
	prefix := strings.ToUpper(token[:6])
	probeURL := d.dirURL + escapeName(prefix) + "*" + tilde + "*" + d.det.Suffix
	res, fp, err := d.probe(ctx, probeURL)
	if err != nil {
		fp = nil
	} else {
		d.s.logf("trace", "%s: non-existent prefix control for %s -> HTTP %d (len=%d body=%016x)",
			d.dirURL, tilde, res.Status, fp.NormLength, fp.BodyHash)
	}

	d.negProbeMu.Lock()
	if existing, ok := d.negProbe[tilde]; ok {
		d.negProbeMu.Unlock()
		return existing
	}
	d.negProbe[tilde] = fp
	d.negProbeMu.Unlock()
	return fp
}

// hit reports whether a wildcard probe produced a CONFIRMED response
// difference relative to the non-existent controls. Status is only one factor:
// the response fingerprint must differ from the baseline, impossible-tilde and
// non-existent-prefix controls, and repeated observations must be consistent.
func (d *dirScan) hit(ctx context.Context, tilde, probeURL string) bool {
	res1, fp1, err := d.probe(ctx, probeURL)
	if err != nil {
		return false
	}
	if isCanonicalRedirect(res1, probeURL) {
		d.s.logf("trace", "%s: probe %s -> HTTP %d [REJECTED: canonical redirect ignored]", d.dirURL, probeURL, res1.Status)
		return false
	}
	wantStatus := d.det.posFor(tilde)
	if res1.Status != wantStatus {
		return false
	}
	controls := d.det.negativeControls()
	if matched, why := matchesAnyFingerprint(fp1, controls); matched {
		d.s.logf("trace", "%s: probe %s -> HTTP %d [REJECTED: identical to non-existent control; %s]", d.dirURL, probeURL, res1.Status, why)
		return false
	}
	negFP := d.tildeNegativeControl(ctx, tilde)
	var firstDiff responseDiff
	if negFP != nil {
		firstDiff = compareFingerprints(negFP, fp1)
		if !firstDiff.Different {
			d.s.logf("trace", "%s: probe %s -> HTTP %d [REJECTED: identical to non-existent prefix control; %s]", d.dirURL, probeURL, res1.Status, firstDiff.Reason)
			return false
		}
	}

	// Repeated validation of the candidate probe.
	res2, fp2, err := d.probe(ctx, probeURL)
	if err != nil || res2.Status != wantStatus || isCanonicalRedirect(res2, probeURL) {
		d.s.logf("trace", "%s: probe %s -> HTTP %d [INCONCLUSIVE: repeated observation failed or changed status]", d.dirURL, probeURL, res1.Status)
		return false
	}
	if matched, why := matchesAnyFingerprint(fp2, controls); matched {
		d.s.logf("trace", "%s: probe %s -> HTTP %d [INCONCLUSIVE: repeated observation matched non-existent control; %s]", d.dirURL, probeURL, res2.Status, why)
		return false
	}
	if negFP != nil {
		if pd := compareFingerprints(negFP, fp2); !pd.Different {
			d.s.logf("trace", "%s: probe %s -> HTTP %d [INCONCLUSIVE: repeated observation matched non-existent prefix control; %s]", d.dirURL, probeURL, res2.Status, pd.Reason)
			return false
		}
	}
	if repeatDiff := compareFingerprints(fp1, fp2); repeatDiff.Different {
		d.s.logf("trace", "%s: probe %s -> HTTP %d [INCONCLUSIVE: repeated observations differed; %s]", d.dirURL, probeURL, res2.Status, repeatDiff.Reason)
		return false
	}
	evidence := "status match differs from negative status"
	if len(controls) > 0 {
		evidence = compareFingerprints(controls[0], fp1).Reason
	}
	if negFP != nil {
		evidence += "; differs from non-existent prefix control: " + firstDiff.Reason
	}
	d.s.logf("trace", "%s: probe %s -> HTTP %d [CONFIRMED: differs from non-existent controls (%s); repeated observations consistent]", d.dirURL, probeURL, res1.Status, evidence)
	return true
}

// isNeg reports whether the probe behaved like a non-matching / non-existent
// URL. Transport errors and responses indistinguishable from known non-existent
// controls are treated as negative so they can never create false positives.
func (d *dirScan) isNeg(ctx context.Context, tilde, probeURL string) bool {
	res, fp, err := d.probe(ctx, probeURL)
	if err != nil {
		return true
	}
	if matched, why := matchesAnyFingerprint(fp, d.det.negativeControls()); matched {
		d.s.logf("trace", "%s: probe %s -> HTTP %d [REJECTED: identical to non-existent control; %s]", d.dirURL, probeURL, res.Status, why)
		return true
	}
	if negFP := d.tildeNegativeControl(ctx, tilde); negFP != nil {
		if diff := compareFingerprints(negFP, fp); !diff.Different {
			d.s.logf("trace", "%s: probe %s -> HTTP %d [REJECTED: identical to non-existent prefix control; %s]", d.dirURL, probeURL, res.Status, diff.Reason)
			return true
		}
	}
	if res.Status == d.det.Neg && d.det.posFor(tilde) != d.det.Neg {
		return true
	}
	return false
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
	if !d.hit(ctx, tilde, d.patFileCandidate(next, tilde)) {
		return
	}

	// Is the filename part complete?
	if d.hit(ctx, tilde, d.patFileFull(next, tilde)) {
		if !d.isNeg(ctx, tilde, d.patFileExact(next, tilde)) {
			d.emit(ctx, next, tilde, "")
		}
		// Look for an extension (.ASP, .CON, ...).
		d.enumExt(ctx, next, tilde, ".")
	}

	// Short filename parts are at most 6 characters before the tilde.
	if len(next) < 6 && !d.isNeg(ctx, tilde, d.patFileDeeper(next, tilde)) {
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
	if !d.hit(ctx, tilde, d.patExtCandidate(file, tilde, ext)) {
		return
	}
	if d.hit(ctx, tilde, d.patExtFull(file, tilde, ext)) {
		if !d.isNeg(ctx, tilde, d.patExtExact(file, tilde, ext)) {
			d.emit(ctx, file, tilde, ext)
		}
	}
	if len(ext) < 4 && !d.isNeg(ctx, tilde, d.patExtDeeper(file, tilde, ext)) {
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
	d.s.logf("debug", "%s: discovered short name candidate %s (%s) [CONFIRMED: response differed from non-existent controls across repeated probes]", d.dirURL, name, kind)
	f := Finding{
		Target:         d.target,
		URL:            d.dirURL + escapeName(name) + trailing,
		Dir:            d.dirPath,
		Name:           name,
		Pattern:        pattern,
		Kind:           kind,
		Partial:        partial,
		Tilde:          tilde,
		FilePart:       file,
		ExtPart:        ext,
		Classification: VerdictConfirmed,
	}

	// Try to recover the long filename from the wordlist.
	if d.s.index != nil {
		if full, ok := d.s.resolveName(ctx, d, file, ext); ok {
			f.Resolved = true
			f.FullName = full
			f.FullURL = d.dirURL + escapeName(full) + trailing
			d.s.logf("debug", "%s: confirmed %s -> %s (%s)", d.dirURL, name, f.FullName, f.FullURL)
		} else {
			d.s.logf("debug", "%s: unresolved candidate %s (no long-name match)", d.dirURL, name)
		}
	} else {
		d.s.logf("debug", "%s: unresolved candidate %s (wordlist disabled)", d.dirURL, name)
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
