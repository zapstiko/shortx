package scanner

import (
	"context"
	"fmt"
	"math/rand"
	"net/url"
	"strings"
	"sync"
)

// Path suffixes appended after the wildcard filename pattern. Different IIS
// versions and configurations handle them differently, so detection tries a
// range of them until one produces a stable, measurable signal.
var quickSuffixes = []string{
	"/",
	"",
	"/.aspx",
	"?aspxerrorpath=/",
}

var thoroughSuffixes = []string{
	"/",
	"",
	"/.aspx",
	"/.asmx",
	"/.ashx",
	"/.asp",
	"/.config",
	"/.svc",
	"/.xamlx",
	"/.soap",
	"/.rem",
	"?aspxerrorpath=/",
	"/.aspx?aspxerrorpath=/",
	"/.vb",
}

// HTTP methods used for wildcard probes, ordered by how quickly/commonly they
// produce a usable signal. The quick list keeps default scans fast with the
// common IIS methods; the thorough list (-p 1) covers the full IANA method set
// (including WebDAV, versioning, CalDAV and SEARCH methods), IIS/Windows and
// Exchange-specific methods, and other commonly deployed HTTP methods.
var quickMethods = []string{
	"OPTIONS", "HEAD", "TRACE", "DEBUG", "GET", "POST", "PUT", "PATCH", "DELETE",
}

var thoroughMethods = []string{
	// Common IIS methods first.
	"OPTIONS", "HEAD", "TRACE", "DEBUG", "GET", "POST", "PUT", "PATCH", "DELETE",
	// Core HTTP and HTTP/2 methods.
	"CONNECT", "PRI", "QUERY",
	// IANA WebDAV, ACL, versioning, binding, ordered collections and CalDAV.
	"ACL", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
	"SEARCH", "REPORT", "VERSION-CONTROL", "CHECKOUT", "CHECKIN", "UNCHECKOUT",
	"MERGE", "LABEL", "UPDATE", "BIND", "REBIND", "UNBIND", "LINK", "UNLINK",
	"ORDERPATCH", "MKWORKSPACE", "MKACTIVITY", "MKCALENDAR", "BASELINE-CONTROL",
	"MKREDIRECTREF", "UPDATEREDIRECTREF",
	// IIS/legacy and commonly seen extension methods.
	"TRACK", "SOURCE", "PURGE", "PROXY",
	// Microsoft Exchange / WebDAV batch, notification and RPC-over-HTTP methods.
	"BMOVE", "BCOPY", "BDELETE", "BPROPFIND", "BPROPPATCH", "X-MS-ENUMATTS",
	"RPC_IN_DATA", "RPC_OUT_DATA", "SUBSCRIBE", "UNSUBSCRIBE", "NOTIFY", "POLL",
	"M-SEARCH",
}

const (
	// baselineObservations is the number of non-existent tilde-less wildcard
	// probes that must agree before a method+suffix combination is calibrated.
	baselineObservations = 3
	// tildeObservations is the number of repeated observations required to
	// confirm a tilde candidate.
	tildeObservations = 2
)

// detectionResult is the classified outcome of probing one directory.
type detectionResult struct {
	det     *Detection
	verdict string
	reason  string
}

// probeOutcome is the classified outcome of one method+suffix combination.
type probeOutcome struct {
	det          *Detection
	stable       bool
	inconclusive bool
	identicalAll bool
	canonical    bool
	reason       string
}

func (s *Scanner) fetchFingerprint(ctx context.Context, method, rawURL string) (*httpResult, *responseFingerprint, error) {
	res, err := s.client.do(ctx, method, rawURL)
	if err != nil {
		return nil, nil, err
	}
	return res, fingerprintResponse(res, rawURL), nil
}

// detect finds a working (method, suffix) probe combination for dirURL and the
// tilde numbers (~1..~4) that currently have 8.3 names behind them. When
// preferred is non-nil (inherited from the parent directory) that combination
// is tried first.
//
// Every decision is based on response differential analysis against known
// non-existent controls (repeated tilde-less wildcard baselines, impossible
// tilde numbers ~0/~9 and a random non-existent prefix control), comparing
// HTTP status, normalized length, relevant headers, and a dynamically
// normalized body fingerprint. Results are classified CONFIRMED, INCONCLUSIVE
// or REJECTED; no candidate is confirmed without a reliable difference.
func (s *Scanner) detect(ctx context.Context, dirURL string, preferred *Detection) (detectionResult, error) {
	suffixes := quickSuffixes
	methods := quickMethods
	if s.opts.Patience >= 1 {
		suffixes = thoroughSuffixes
		methods = thoroughMethods
	}
	if s.opts.Suffix != nil {
		suffixes = []string{*s.opts.Suffix}
	}
	if s.opts.Method != "" {
		methods = []string{s.opts.Method}
	}

	var lastErr error
	sawStable := false
	sawInconclusive := false
	sawIdenticalAll := false
	sawDifferentiated := false
	var inconclusiveReason string

	recordNonDet := func(o probeOutcome) {
		if o.stable {
			sawStable = true
		}
		if o.canonical {
			sawDifferentiated = true
		}
		if o.inconclusive {
			sawInconclusive = true
			if o.identicalAll {
				sawIdenticalAll = true
			}
			if inconclusiveReason == "" {
				inconclusiveReason = o.reason
			}
			return
		}
		if o.stable && o.det == nil && !o.identicalAll {
			sawDifferentiated = true
		}
	}

	if preferred != nil {
		o, err := s.probeCombo(ctx, dirURL, preferred.Method, preferred.Suffix)
		if err != nil {
			if ctx.Err() != nil {
				return detectionResult{}, ctx.Err()
			}
			lastErr = err
		} else {
			if o.det != nil {
				s.logf("debug", "%s: inherited probe works (method=%s suffix=%q) [CONFIRMED: %s]",
					dirURL, o.det.Method, o.det.Suffix, o.reason)
				return detectionResult{det: o.det, verdict: VerdictConfirmed, reason: o.reason}, nil
			}
			// For subdirectories an inherited probe that is stable without a
			// match (including a uniform empty-directory response) simply means
			// no 8.3 names were found in this directory.
			if o.stable && !o.inconclusive || (o.stable && o.identicalAll) {
				s.logf("debug", "%s: inherited probe is stable but no 8.3 names matched [REJECTED: %s]", dirURL, o.reason)
				return detectionResult{verdict: VerdictRejected, reason: o.reason}, nil
			}
			recordNonDet(o)
		}
	}

	for _, suffix := range suffixes {
		for _, method := range methods {
			if preferred != nil && method == preferred.Method && suffix == preferred.Suffix {
				continue
			}
			o, err := s.probeCombo(ctx, dirURL, method, suffix)
			if err != nil {
				if ctx.Err() != nil {
					return detectionResult{}, ctx.Err()
				}
				lastErr = err
				continue
			}
			if o.det != nil {
				s.logf("debug", "%s: working probe method=%s suffix=%q tildes=%v pos=%d neg=%d [CONFIRMED: %s]",
					dirURL, o.det.Method, o.det.Suffix, o.det.Tildes, o.det.Pos, o.det.Neg, o.reason)
				return detectionResult{det: o.det, verdict: VerdictConfirmed, reason: o.reason}, nil
			}
			recordNonDet(o)
		}
	}

	if lastErr != nil && !sawStable && !sawDifferentiated && !sawInconclusive {
		return detectionResult{}, lastErr
	}
	if sawInconclusive && !sawDifferentiated {
		reason := inconclusiveReason
		if sawIdenticalAll {
			reason = "server returned identical responses for all requests; 8.3 detection limitation: cannot distinguish real matches from non-existent controls"
		}
		if reason == "" {
			reason = "no reliable response difference could be measured (unstable or identical responses)"
		}
		return detectionResult{verdict: VerdictInconclusive, reason: reason}, nil
	}
	reason := "no reliable 8.3 response difference found"
	if sawDifferentiated {
		reason = "tilde responses matched non-existent controls or the server is not vulnerable/patched"
	}
	return detectionResult{verdict: VerdictRejected, reason: reason}, nil
}

// probeCombo evaluates a single HTTP method + suffix combination with response
// differential analysis.
//
// It calibrates multiple non-existent, tilde-less wildcard baselines (*5* to
// *9*) and two impossible-tilde controls (*~0* and *~9*). A tilde candidate
// must differ reliably from all of those controls, from a random non-existent
// prefix control (*QXZ9K2*~N*), and across repeated observations. Responses are
// compared using status, normalized length, relevant headers and a
// dynamically normalized body fingerprint (with token similarity for small
// dynamic differences).
func (s *Scanner) probeCombo(ctx context.Context, dirURL, method, suffix string) (probeOutcome, error) {
	// 1. Baseline calibration with multiple non-existent filename controls.
	var baseline *responseFingerprint
	baselineStatus := 0
	baseDigit := rand.Intn(5)
	for i := 0; i < baselineObservations; i++ {
		n := 5 + (baseDigit+i)%5
		probeURL := fmt.Sprintf("%s*%d*%s", dirURL, n, suffix)
		res, fp, err := s.fetchFingerprint(ctx, method, probeURL)
		if err != nil {
			s.logf("debug", "%s: baseline probe %s %s failed: %v", dirURL, method, probeURL, err)
			return probeOutcome{reason: "baseline probe failed: " + err.Error()}, err
		}
		if isCanonicalRedirect(res, probeURL) {
			s.logf("debug", "%s: baseline %s suffix=%q %s -> HTTP %d (canonical redirect, skipped)", dirURL, method, suffix, probeURL, res.Status)
			return probeOutcome{canonical: true, reason: "canonical redirect on baseline probe"}, nil
		}
		if i == 0 {
			baseline, baselineStatus = fp, res.Status
			continue
		}
		diff := compareFingerprints(baseline, fp)
		if diff.Different {
			s.logf("debug", "%s: baseline unstable for %s suffix=%q (%d vs %d): %s [INCONCLUSIVE: skipped combination]",
				dirURL, method, suffix, res.Status, baselineStatus, diff.Reason)
			return probeOutcome{inconclusive: true, reason: "baseline responses differed across repeated observations: " + diff.Reason}, nil
		}
	}
	s.logf("debug", "%s: baseline %s suffix=%q -> HTTP %d (len=%d rawLen=%d body=%016x headers=[%s])",
		dirURL, method, suffix, baselineStatus, baseline.NormLength, baseline.RawLength, baseline.BodyHash, baseline.HeaderInfo)

	// 2. Known non-existent filename controls using impossible tilde numbers.
	tildeControls := make([]*responseFingerprint, 0, 2)
	for _, controlTilde := range []string{"~0", "~9"} {
		controlURL := fmt.Sprintf("%s*%s*%s", dirURL, controlTilde, suffix)
		res, fp, err := s.fetchFingerprint(ctx, method, controlURL)
		if err != nil {
			s.logf("debug", "%s: non-existent tilde control %s %s %s failed: %v", dirURL, controlTilde, method, controlURL, err)
			return probeOutcome{reason: "control probe failed: " + err.Error()}, err
		}
		if isCanonicalRedirect(res, controlURL) {
			s.logf("debug", "%s: impossible-tilde control %s %s %s -> HTTP %d (canonical redirect, skipped)", dirURL, controlTilde, method, controlURL, res.Status)
			return probeOutcome{stable: true, canonical: true, reason: "canonical redirect on impossible-tilde control"}, nil
		}
		tildeControls = append(tildeControls, fp)
		s.logf("debug", "%s: non-existent tilde control %s %s -> %s", dirURL, controlTilde, method, fp.summary())
	}
	if diff := compareFingerprints(tildeControls[0], tildeControls[1]); diff.Different {
		s.logf("debug", "%s: impossible-tilde controls ~0 and ~9 disagree: %s [INCONCLUSIVE: unreliable controls]", dirURL, diff.Reason)
		return probeOutcome{stable: true, inconclusive: true, reason: "impossible-tilde controls disagreed: " + diff.Reason}, nil
	}

	negativeControls := make([]*responseFingerprint, 0, 1+len(tildeControls))
	negativeControls = append(negativeControls, baseline)
	negativeControls = append(negativeControls, tildeControls...)

	controlsMatchBaseline := true
	for _, c := range tildeControls {
		if compareFingerprints(baseline, c).Different {
			controlsMatchBaseline = false
			break
		}
	}
	allObservedSameBaseline := controlsMatchBaseline
	sawInconclusive := false
	sawRejected := false
	var inconclusiveReason string

	var tildes []string
	pos := 0
	posByTilde := make(map[string]int)
	tildeNeg := make(map[string]*responseFingerprint)

	for i := 1; i <= 4; i++ {
		tilde := fmt.Sprintf("~%d", i)
		probeURL := fmt.Sprintf("%s*~%d*%s", dirURL, i, suffix)
		res1, fp1, err := s.fetchFingerprint(ctx, method, probeURL)
		if err != nil {
			s.logf("debug", "%s: tilde check %s %s %s failed: %v", dirURL, method, tilde, probeURL, err)
			return probeOutcome{reason: "tilde probe failed: " + err.Error()}, err
		}
		if isCanonicalRedirect(res1, probeURL) {
			s.logf("debug", "%s: tilde check %s %s %s -> HTTP %d [REJECTED: canonical redirect ignored]", dirURL, method, tilde, probeURL, res1.Status)
			allObservedSameBaseline = false
			sawRejected = true
			continue
		}
		baselineDiff := compareFingerprints(baseline, fp1)
		if !baselineDiff.Different {
			s.logf("debug", "%s: tilde check %s %s %s -> HTTP %d (baseline %d, no match) [REJECTED: %s]",
				dirURL, method, tilde, probeURL, res1.Status, baselineStatus, baselineDiff.Reason)
			continue
		}
		allObservedSameBaseline = false

		// The candidate must differ from the impossible-tilde controls too.
		if matched, why := matchesAnyFingerprint(fp1, tildeControls); matched {
			sawRejected = true
			s.logf("debug", "%s: tilde check %s %s -> HTTP %d, impossible-tilde controls -> HTTP %d [REJECTED: identical to non-existent tilde control; %s]",
				dirURL, method, tilde, res1.Status, tildeControls[0].Status, why)
			continue
		}

		// Compare against a known non-existent filename control with the same
		// tilde and a random 6-character prefix.
		prefixFP, prefixStatus, err := s.probeTildePrefixControl(ctx, dirURL, method, tilde, suffix)
		if err != nil {
			s.logf("debug", "%s: non-existent prefix control for %s failed: %v", dirURL, tilde, err)
			return probeOutcome{reason: "prefix control failed: " + err.Error()}, err
		}
		var prefixDiff responseDiff
		if prefixFP != nil {
			prefixDiff = compareFingerprints(prefixFP, fp1)
			if !prefixDiff.Different {
				sawRejected = true
				s.logf("debug", "%s: tilde check %s %s -> HTTP %d [REJECTED: response identical to non-existent prefix control (HTTP %d); %s]",
					dirURL, method, tilde, res1.Status, prefixStatus, prefixDiff.Reason)
				continue
			}
		}

		// Repeated validation: issue the same tilde probe again.
		res2, fp2, err := s.fetchFingerprint(ctx, method, probeURL)
		if err != nil {
			sawInconclusive = true
			if inconclusiveReason == "" {
				inconclusiveReason = "repeated tilde probe failed: " + err.Error()
			}
			s.logf("debug", "%s: tilde check %s %s repeat failed: %v [INCONCLUSIVE]", dirURL, method, tilde, err)
			continue
		}
		if isCanonicalRedirect(res2, probeURL) {
			sawInconclusive = true
			if inconclusiveReason == "" {
				inconclusiveReason = "repeated tilde observation returned a canonical redirect"
			}
			s.logf("debug", "%s: tilde check %s %s repeat -> HTTP %d (canonical redirect) [INCONCLUSIVE]", dirURL, method, tilde, res2.Status)
			continue
		}
		repeatDiff := compareFingerprints(fp1, fp2)
		if repeatDiff.Different {
			sawInconclusive = true
			if inconclusiveReason == "" {
				inconclusiveReason = "repeated tilde observations differed: " + repeatDiff.Reason
			}
			s.logf("debug", "%s: tilde check %s %s -> HTTP %d [INCONCLUSIVE: repeated observations differed; %s]",
				dirURL, method, tilde, res1.Status, repeatDiff.Reason)
			continue
		}
		if matched, why := matchesAnyFingerprint(fp2, negativeControls); matched {
			sawInconclusive = true
			if inconclusiveReason == "" {
				inconclusiveReason = "repeated tilde observation matched a non-existent control: " + why
			}
			s.logf("debug", "%s: tilde check %s %s -> HTTP %d [INCONCLUSIVE: repeated observation matched a non-existent control; %s]",
				dirURL, method, tilde, res2.Status, why)
			continue
		}
		if prefixFP != nil {
			if pd := compareFingerprints(prefixFP, fp2); !pd.Different {
				sawInconclusive = true
				if inconclusiveReason == "" {
					inconclusiveReason = "repeated tilde observation matched the non-existent prefix control: " + pd.Reason
				}
				s.logf("debug", "%s: tilde check %s %s -> HTTP %d [INCONCLUSIVE: repeated observation matched non-existent prefix control; %s]",
					dirURL, method, tilde, res2.Status, pd.Reason)
				continue
			}
		}

		// Confirmed: differs from all non-existent controls and repeated
		// observations were consistent.
		evidence := baselineDiff.Reason
		if prefixFP != nil {
			evidence += "; differs from non-existent prefix control (HTTP " + fmt.Sprint(prefixStatus) + ") by " + prefixDiff.Reason
		}
		s.logf("debug", "%s: tilde check %s %s matched: HTTP %d vs baseline %d [CONFIRMED: differs from non-existent controls (%s); repeated observations consistent (%d/%d)]",
			dirURL, method, tilde, res1.Status, baselineStatus, evidence, tildeObservations, tildeObservations)
		tildes = append(tildes, tilde)
		pos = res1.Status
		posByTilde[tilde] = res1.Status
		if prefixFP != nil {
			tildeNeg[tilde] = prefixFP
		}
	}

	if len(tildes) > 0 {
		det := &Detection{
			Method:        method,
			Suffix:        suffix,
			Tildes:        tildes,
			Pos:           pos,
			Neg:           baselineStatus,
			baseline:      baseline,
			tildeControls: tildeControls,
			tildeNeg:      tildeNeg,
			posByTilde:    posByTilde,
		}
		return probeOutcome{det: det, stable: true, reason: "candidate responses reliably differed from non-existent controls"}, nil
	}

	if allObservedSameBaseline {
		reason := "server returned identical responses for all requests; 8.3 detection limitation: cannot distinguish real matches from non-existent controls"
		s.logf("debug", "%s: %s [INCONCLUSIVE: %s]", dirURL, method, reason)
		return probeOutcome{stable: true, inconclusive: true, identicalAll: true, reason: reason}, nil
	}
	if sawInconclusive {
		reason := inconclusiveReason
		if reason == "" {
			reason = "responses were unstable across repeated observations"
		}
		return probeOutcome{stable: true, inconclusive: true, reason: reason}, nil
	}
	if !sawRejected && controlsMatchBaseline {
		reason := "no reliable response difference found"
		s.logf("debug", "%s: %s suffix=%q [REJECTED: %s]", dirURL, method, suffix, reason)
		return probeOutcome{stable: true, reason: reason}, nil
	}
	reason := "tilde responses were identical to non-existent controls"
	if sawRejected {
		reason = "all tilde candidates were rejected against non-existent controls"
	}
	s.logf("debug", "%s: %s suffix=%q [REJECTED: %s]", dirURL, method, suffix, reason)
	return probeOutcome{stable: true, reason: reason}, nil
}

// probeTildePrefixControl requests a known non-existent short-name prefix with
// the same tilde and suffix. A server that answers identically for real and
// random prefixes is not providing a reliable 8.3 signal.
func (s *Scanner) probeTildePrefixControl(ctx context.Context, dirURL, method, tilde, suffix string) (*responseFingerprint, int, error) {
	token, err := randomToken(6)
	if err != nil || len(token) < 6 {
		token = "QXZ9K2"
	}
	prefix := strings.ToUpper(token[:6])
	controlURL := fmt.Sprintf("%s%s*%s*%s", dirURL, prefix, tilde, suffix)
	res, fp, err := s.fetchFingerprint(ctx, method, controlURL)
	if err != nil {
		return nil, 0, err
	}
	if isCanonicalRedirect(res, controlURL) {
		s.logf("debug", "%s: non-existent prefix control %s -> HTTP %d (canonical redirect, ignored)", dirURL, controlURL, res.Status)
		return nil, res.Status, nil
	}
	s.logf("trace", "%s: non-existent prefix control %s -> HTTP %d (len=%d body=%016x)", dirURL, controlURL, res.Status, fp.NormLength, fp.BodyHash)
	return fp, res.Status, nil
}

// buildCharsets discovers which filename and extension characters actually
// occur behind each tilde. It is a cheap pre-filter that keeps the recursive
// enumeration from trying every character at every position. A probe only
// counts as a hit when it differs from the non-existent controls.
func (s *Scanner) buildCharsets(ctx context.Context, dirURL string, det *Detection) (map[string]string, map[string]string) {
	type probe struct {
		tilde string
		kind  byte // 'f' filename, 'e' extension
		ch    rune
		url   string
	}
	var probes []probe
	for _, tilde := range det.Tildes {
		for _, ch := range s.opts.Chars {
			probes = append(probes, probe{
				tilde: tilde, kind: 'f', ch: ch,
				url: dirURL + "*" + escapeName(string(ch)) + "*" + tilde + "*" + det.Suffix,
			})
		}
		for _, ch := range s.opts.ExtChars {
			probes = append(probes, probe{
				tilde: tilde, kind: 'e', ch: ch,
				url: dirURL + "*" + tilde + "*" + escapeName(string(ch)) + "*" + det.Suffix,
			})
		}
	}

	hits := make([]bool, len(probes))
	var wg sync.WaitGroup
	for i := range probes {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := s.client.do(ctx, det.Method, probes[i].url)
			if err != nil {
				return
			}
			if res.Status == det.Neg && det.posFor(probes[i].tilde) != det.Neg {
				return
			}
			fp := fingerprintResponse(res, probes[i].url)
			if _, _, matched := det.matchesNegative(fp); matched {
				return
			}
			hits[i] = true
		}(i)
	}
	wg.Wait()

	fileBuf := make(map[string]*strings.Builder, len(det.Tildes))
	extBuf := make(map[string]*strings.Builder, len(det.Tildes))
	for _, tilde := range det.Tildes {
		fileBuf[tilde] = &strings.Builder{}
		extBuf[tilde] = &strings.Builder{}
	}
	for i, p := range probes {
		if !hits[i] {
			continue
		}
		if p.kind == 'f' {
			fileBuf[p.tilde].WriteRune(p.ch)
		} else {
			extBuf[p.tilde].WriteRune(p.ch)
		}
	}

	fileChars := make(map[string]string, len(det.Tildes))
	extChars := make(map[string]string, len(det.Tildes))
	for _, tilde := range det.Tildes {
		fileChars[tilde] = fileBuf[tilde].String()
		extChars[tilde] = extBuf[tilde].String()
	}
	return fileChars, extChars
}

// isCanonicalRedirect reports whether res is a redirect that merely upgrades
// the scheme (http -> https) or adds a trailing slash while keeping the same
// path. Such redirects are not evidence of an 8.3 short name match.
func isCanonicalRedirect(res *httpResult, reqURL string) bool {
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
	tp := strings.TrimSuffix(target.Path, "/")
	bp := strings.TrimSuffix(base.Path, "/")
	// http -> https upgrade for the same path.
	if base.Scheme == "http" && target.Scheme == "https" && strings.EqualFold(tp, bp) {
		return true
	}
	// Trailing-slash canonicalisation for the same path.
	if strings.EqualFold(target.Scheme, base.Scheme) && strings.EqualFold(target.Path, base.Path+"/") {
		return true
	}
	return false
}
