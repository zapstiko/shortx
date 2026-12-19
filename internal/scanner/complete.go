package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	cands := s.index.candidates(file, ext)
	if len(cands) == 0 {
		return "", false
	}

	mode := d.autocompleteMode(ctx)
	if ctx.Err() != nil {
		return "", false
	}
	if mode != AutocompleteMethod && mode != AutocompleteStatus {
		return "", false
	}

	for _, c := range cands {
		if ctx.Err() != nil {
			return "", false
		}
		escaped := escapeName(c.Name)
		key := strings.ToLower(escaped)

		d.mu.Lock()
		exists, tested := d.tested[key]
		d.mu.Unlock()
		if !tested {
			switch mode {
			case AutocompleteMethod:
				res, err := s.client.do(ctx, invalidMethod, d.dirURL+escaped)
				exists = err == nil && res.Status == 405
			case AutocompleteStatus:
				res, err := s.client.do(ctx, "GET", d.dirURL+escaped)
				exists = err == nil && !d.negStatuses[res.Status]
			}
			d.mu.Lock()
			d.tested[key] = exists
			d.mu.Unlock()
			s.logf("trace", "%s: long-name candidate %q exists=%v (mode=%s)", d.dirURL, c.Name, exists, mode)
		}
		if exists {
			s.logf("debug", "%s: resolved short name candidate %q (mode=%s)", d.dirURL, c.Name, mode)
			return c.Name, true
		}
	}
	return "", false
}

// autocompleteMode selects and initialises the existence oracle for this
// directory. In auto mode an invalid HTTP method is tried first; if the server
// does not answer 405, a status-code comparison against random nonexistent
// paths is used instead.
func (d *dirScan) autocompleteMode(ctx context.Context) string {
	d.acMu.Lock()
	defer d.acMu.Unlock()
	if d.acMode != "" {
		return d.acMode
	}

	mode := d.s.opts.Autocomplete
	if mode == AutocompleteAuto {
		res, err := d.s.client.do(ctx, invalidMethod, d.dirURL)
		if err == nil && res.Status == 405 {
			mode = AutocompleteMethod
		} else {
			mode = AutocompleteStatus
		}
	}

	if mode == AutocompleteStatus {
		negs := make(map[int]bool)
		for i := 0; i < 2; i++ {
			token, _ := randomToken(8)
			res, err := d.s.client.do(ctx, "GET", d.dirURL+"shortx_"+token+".aspx")
			if err == nil {
				negs[res.Status] = true
			}
		}
		if len(negs) == 0 {
			// Could not sample the server (e.g. transient errors); assume the
			// conventional not-found status so every candidate is not reported
			// as existing.
			negs[404] = true
		}
		d.negStatuses = negs
	}

	d.acMode = mode
	d.s.logf("debug", "%s: long-name resolution mode=%s", d.dirURL, mode)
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
