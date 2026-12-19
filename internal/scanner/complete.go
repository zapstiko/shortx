package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"path"
	"strings"
)

// invalidMethod is a syntactically valid but unregistered HTTP method. IIS
// answers 405 Method Not Allowed for existing paths and 404 for missing ones,
// which makes it a low-noise existence oracle for long-name candidates.
const invalidMethod = "_"

// resolveName attempts to map a discovered short name back to one of its
// possible long filenames from the wordlist. Candidates are verified against
// the server before being accepted.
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
			if s.candidateExists(ctx, d, c, oracle) {
				s.logf("debug", "%s: resolved short name candidate %q (oracle=%s)", d.dirURL, c.Name, oracle)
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
	// the site root (while files return 404), or status codes alone may be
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
// caches the result for this directory.
func (s *Scanner) candidateExists(ctx context.Context, d *dirScan, c wordCandidate, oracle string) bool {
	escaped := escapeName(c.Name)
	key := oracle + "\x00" + strings.ToLower(escaped)

	d.mu.Lock()
	exists, tested := d.tested[key]
	d.mu.Unlock()
	if tested {
		s.logf("trace", "%s: long-name candidate %q exists=%v (oracle=%s, cached)", d.dirURL, c.Name, exists, oracle)
		return exists
	}

	switch oracle {
	case AutocompleteMethod:
		res, err := s.client.do(ctx, invalidMethod, d.dirURL+escaped)
		exists = err == nil && res.Status == http.StatusMethodNotAllowed
	case AutocompleteStatus:
		res, err := s.client.do(ctx, "GET", d.dirURL+escaped)
		exists = err == nil && !d.negativeStatuses(ctx, path.Ext(c.Name))[res.Status]
	}

	d.mu.Lock()
	d.tested[key] = exists
	d.mu.Unlock()
	s.logf("trace", "%s: long-name candidate %q exists=%v (oracle=%s)", d.dirURL, c.Name, exists, oracle)
	return exists
}

// negativeStatuses returns the response statuses the server gives for random
// non-existent paths that use the same extension as a candidate (for example
// ".aspx" or ".config"; "" for names without an extension). Sampling per
// extension matters because IIS handlers and reverse proxies often answer
// differently depending on the requested file type.
func (d *dirScan) negativeStatuses(ctx context.Context, ext string) map[int]bool {
	d.negMu.Lock()
	if d.negByExt == nil {
		d.negByExt = make(map[string]map[int]bool)
	}
	if negs, ok := d.negByExt[ext]; ok {
		d.negMu.Unlock()
		return negs
	}
	d.negMu.Unlock()

	negs := make(map[int]bool)
	for i := 0; i < 2; i++ {
		token, _ := randomToken(8)
		res, err := d.s.client.do(ctx, "GET", d.dirURL+"shortx_"+token+ext)
		if err == nil {
			negs[res.Status] = true
		}
	}
	if len(negs) == 0 {
		// Could not sample the server (e.g. transient errors); assume the
		// conventional not-found status so candidates are not all reported as
		// existing.
		negs[http.StatusNotFound] = true
	}

	d.negMu.Lock()
	defer d.negMu.Unlock()
	if existing, ok := d.negByExt[ext]; ok {
		return existing // another goroutine sampled this extension first
	}
	d.negByExt[ext] = negs
	d.s.logf("debug", "%s: sampled negative statuses for extension %q: %v", d.dirURL, ext, negs)
	return negs
}

// autocompleteMode selects the existence oracle for this directory. In auto
// mode an invalid HTTP method is tried first; if the server does not answer
// 405, status-code comparison (against per-extension random paths) is used
// instead.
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
			mode = AutocompleteMethod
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
