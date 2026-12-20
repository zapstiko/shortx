package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"path"
	"strings"
)

// invalidMethod is a syntactically valid but unregistered HTTP method. IIS
// answers 405 Method Not Allowed for existing paths and 404 for missing ones,
// which makes it a low-noise existence oracle for long-name candidates.
const invalidMethod = "_"

// candidateVerdict is the classified result of verifying a long-name
// candidate against the server.
type candidateVerdict struct {
	exists  bool
	verdict string
	reason  string
}

// resolveName attempts to map a discovered short name back to one of its
// possible long filenames from the wordlist. Candidates are verified against
// the server using response differential analysis against non-existent
// controls before being accepted.
func (s *Scanner) resolveName(ctx context.Context, d *dirScan, file, ext string) (string, bool) {
	cands := s.index.candidatesWithExtensions(file, ext)
	if len(cands) == 0 {
		s.logf("debug", "%s: no long-name candidates for %s%s", d.dirURL, file, ext)
		return "", false
	}

	mode := d.autocompleteMode(ctx)
	if ctx.Err() != nil {
		return "", false
	}
	if mode != AutocompleteMethod && mode != AutocompleteStatus {
		s.logf("debug", "%s: long-name resolution skipped for %s%s (oracle=%s)", d.dirURL, file, ext, mode)
		return "", false
	}
	s.logf("debug", "%s: resolving %s%s against %d candidate(s) (oracle=%s)", d.dirURL, file, ext, len(cands), mode)

	try := func(oracle string) (string, bool) {
		for _, c := range cands {
			if ctx.Err() != nil {
				return "", false
			}
			cv := s.candidateExists(ctx, d, c, oracle)
			if cv.exists {
				s.logf("debug", "%s: resolved short name candidate %q (oracle=%s) [CONFIRMED: %s]", d.dirURL, c.Name, oracle, cv.reason)
				return c.Name, true
			}
		}
		return "", false
	}

	if name, ok := try(mode); ok {
		return name, true
	}

	// In auto mode, fall back to the other existence oracle when the preferred
	// one found nothing. For example, a server may answer "_" with 405 only for
	// the site root (while files return 404), or status codes may be
	// misleading; the other oracle can still confirm the candidate.
	if s.opts.Autocomplete == AutocompleteAuto {
		other := AutocompleteStatus
		if mode == AutocompleteStatus {
			other = AutocompleteMethod
		}
		s.logf("debug", "%s: no match with oracle %s for %s%s; trying oracle %s", d.dirURL, mode, file, ext, other)
		if name, ok := try(other); ok {
			return name, true
		}
	}
	s.logf("debug", "%s: no long-name match for %s%s after %d candidate(s)", d.dirURL, file, ext, len(cands))
	return "", false
}

// candidateExists verifies one long-name candidate with the given oracle and
// caches the classified result for this directory.
func (s *Scanner) candidateExists(ctx context.Context, d *dirScan, c wordCandidate, oracle string) candidateVerdict {
	escaped := escapeName(c.Name)
	key := oracle + "\x00" + strings.ToLower(escaped)

	d.mu.Lock()
	cv, tested := d.tested[key]
	d.mu.Unlock()
	if tested {
		s.logf("trace", "%s: long-name candidate %q exists=%v (oracle=%s, cached) [%s: %s]",
			d.dirURL, c.Name, cv.exists, oracle, cv.verdict, cv.reason)
		return cv
	}

	switch oracle {
	case AutocompleteMethod:
		cv = s.verifyMethodCandidate(ctx, d, c, escaped)
	case AutocompleteStatus:
		cv = s.verifyStatusCandidate(ctx, d, c, escaped)
	default:
		cv = candidateVerdict{verdict: VerdictRejected, reason: "unknown oracle " + oracle}
	}

	d.mu.Lock()
	d.tested[key] = cv
	d.mu.Unlock()
	s.logf("trace", "%s: long-name candidate %q exists=%v (oracle=%s) [%s: %s]",
		d.dirURL, c.Name, cv.exists, oracle, cv.verdict, cv.reason)
	return cv
}

// verifyMethodCandidate validates a long-name candidate with the "_" method
// oracle. The 405 response must differ from responses for known non-existent
// names of the same extension, and must be consistent across two observations.
func (s *Scanner) verifyMethodCandidate(ctx context.Context, d *dirScan, c wordCandidate, escaped string) candidateVerdict {
	controls := d.methodNegatives(ctx, path.Ext(c.Name))
	if len(controls) == 0 {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "could not sample non-existent method-oracle controls"}
	}
	target := d.dirURL + escaped
	res1, fp1, err := s.fetchFingerprint(ctx, invalidMethod, target)
	if err != nil {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "method-oracle request failed: " + err.Error()}
	}
	if res1.Status != http.StatusMethodNotAllowed {
		return candidateVerdict{verdict: VerdictRejected, reason: fmt.Sprintf("method oracle returned HTTP %d, want 405 (oracle=method)", res1.Status)}
	}
	if matched, why := matchesAnyFingerprint(fp1, controls); matched {
		return candidateVerdict{verdict: VerdictRejected, reason: "response identical to non-existent method-oracle control: " + why}
	}
	firstDiff := compareFingerprints(controls[0], fp1)

	res2, fp2, err := s.fetchFingerprint(ctx, invalidMethod, target)
	if err != nil || res2.Status != http.StatusMethodNotAllowed {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "repeated method-oracle observation failed or changed status"}
	}
	if matched, why := matchesAnyFingerprint(fp2, controls); matched {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "repeated observation matched non-existent method-oracle control: " + why}
	}
	if repeatDiff := compareFingerprints(fp1, fp2); repeatDiff.Different {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "repeated method-oracle observations differed: " + repeatDiff.Reason}
	}
	return candidateVerdict{exists: true, verdict: VerdictConfirmed, reason: "status 405 differs from non-existent method-oracle control: " + firstDiff.Reason + "; repeated observations consistent"}
}

// verifyStatusCandidate validates a long-name candidate with the GET status
// oracle. The candidate response fingerprint must differ from known
// non-existent paths using the same extension, and repeated observations must
// be consistent.
func (s *Scanner) verifyStatusCandidate(ctx context.Context, d *dirScan, c wordCandidate, escaped string) candidateVerdict {
	controls := d.statusNegatives(ctx, path.Ext(c.Name))
	if len(controls) == 0 {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "could not sample non-existent extension controls"}
	}
	target := d.dirURL + escaped
	_, fp1, err := s.fetchFingerprint(ctx, "GET", target)
	if err != nil {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "status-oracle request failed: " + err.Error()}
	}
	if matched, why := matchesAnyFingerprint(fp1, controls); matched {
		return candidateVerdict{verdict: VerdictRejected, reason: "response identical to non-existent extension control: " + why}
	}
	firstDiff := compareFingerprints(controls[0], fp1)

	_, fp2, err := s.fetchFingerprint(ctx, "GET", target)
	if err != nil {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "repeated status-oracle observation failed: " + err.Error()}
	}
	if matched, why := matchesAnyFingerprint(fp2, controls); matched {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "repeated observation matched non-existent extension control: " + why}
	}
	if repeatDiff := compareFingerprints(fp1, fp2); repeatDiff.Different {
		return candidateVerdict{verdict: VerdictInconclusive, reason: "repeated status-oracle observations differed: " + repeatDiff.Reason}
	}
	return candidateVerdict{exists: true, verdict: VerdictConfirmed, reason: "response differs from non-existent extension control: " + firstDiff.Reason + "; repeated observations consistent"}
}

// statusNegatives returns fingerprints of two random non-existent paths using
// the same extension (for example ".aspx" or ".config"; "" for names without
// an extension). Sampling per extension matters because IIS handlers and
// reverse proxies often answer differently depending on the requested file
// type.
func (d *dirScan) statusNegatives(ctx context.Context, ext string) []*responseFingerprint {
	d.negMu.Lock()
	if fps, ok := d.statusNegByExt[ext]; ok {
		d.negMu.Unlock()
		return fps
	}
	d.negMu.Unlock()

	fps := d.sampleNegatives(ctx, "GET", ext)

	d.negMu.Lock()
	if existing, ok := d.statusNegByExt[ext]; ok {
		d.negMu.Unlock()
		return existing
	}
	d.statusNegByExt[ext] = fps
	d.negMu.Unlock()
	d.s.logf("debug", "%s: sampled %d non-existent GET control(s) for extension %q", d.dirURL, len(fps), ext)
	return fps
}

// methodNegatives returns fingerprints of two random non-existent paths probed
// with the unregistered "_" method, used to validate the method oracle.
func (d *dirScan) methodNegatives(ctx context.Context, ext string) []*responseFingerprint {
	d.negMu.Lock()
	if fps, ok := d.methodNegByExt[ext]; ok {
		d.negMu.Unlock()
		return fps
	}
	d.negMu.Unlock()

	fps := d.sampleNegatives(ctx, invalidMethod, ext)

	d.negMu.Lock()
	if existing, ok := d.methodNegByExt[ext]; ok {
		d.negMu.Unlock()
		return existing
	}
	d.methodNegByExt[ext] = fps
	d.negMu.Unlock()
	d.s.logf("debug", "%s: sampled %d non-existent method-oracle control(s) for extension %q", d.dirURL, len(fps), ext)
	return fps
}

func (d *dirScan) sampleNegatives(ctx context.Context, method, ext string) []*responseFingerprint {
	var out []*responseFingerprint
	for i := 0; i < 2; i++ {
		token, _ := randomToken(8)
		url := d.dirURL + "shortx_" + token + ext
		res, err := d.s.client.do(ctx, method, url)
		if err != nil {
			continue
		}
		out = append(out, fingerprintResponse(res, url))
	}
	return out
}

// autocompleteMode selects the existence oracle for this directory. In auto
// mode an invalid HTTP method is tried first; if the server does not answer
// 405, or answers 405 to a known non-existent control as well, status-code and
// fingerprint comparison (against per-extension random paths) is used instead.
func (d *dirScan) autocompleteMode(ctx context.Context) string {
	d.acMu.Lock()
	defer d.acMu.Unlock()
	if d.acMode != "" {
		return d.acMode
	}

	mode := d.s.opts.Autocomplete
	if mode == AutocompleteAuto {
		res, err := d.s.client.do(ctx, invalidMethod, d.dirURL)
		if err == nil && res.Status == http.StatusMethodNotAllowed {
			// Validate the method oracle with a guaranteed non-existent name:
			// a server answering 405 to "_" for every path cannot prove that
			// wordlist candidates exist.
			token, _ := randomToken(8)
			controlURL := d.dirURL + "shortx_" + token
			cres, cerr := d.s.client.do(ctx, invalidMethod, controlURL)
			if cerr == nil && cres.Status != http.StatusMethodNotAllowed {
				mode = AutocompleteMethod
			} else {
				mode = AutocompleteStatus
				if cerr != nil {
					d.s.logf("debug", "%s: method oracle rejected (non-existent control failed: %v); using status oracle", d.dirURL, cerr)
				} else {
					d.s.logf("debug", "%s: method oracle rejected (non-existent control returned HTTP %d); using status oracle [REJECTED: oracle unreliable]", d.dirURL, cres.Status)
				}
			}
		} else {
			mode = AutocompleteStatus
		}
	}

	d.acMode = mode
	d.s.logf("debug", "%s: long-name resolution oracle=%s", d.dirURL, mode)
	return mode
}

// randomToken returns n random hex characters.
func randomToken(n int) (string, error) {
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b)[:n], nil
}
