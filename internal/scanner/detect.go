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

// detect finds a working (method, suffix) probe combination for dirURL and the
// tilde numbers (~1..~4) that currently have 8.3 names behind them. When
// preferred is non-nil (inherited from the parent directory) that combination
// is tried first.
func (s *Scanner) detect(ctx context.Context, dirURL string, preferred *Detection) (*Detection, error) {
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

	if preferred != nil {
		det, stable, err := s.probeCombo(ctx, dirURL, preferred.Method, preferred.Suffix)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
		} else {
			if stable {
				sawStable = true
			}
			if det != nil {
				s.logf("debug", "%s: inherited probe works (method=%s suffix=%q)", dirURL, det.Method, det.Suffix)
				return det, nil
			}
			if stable {
				s.logf("debug", "%s: inherited probe is stable but no 8.3 names matched", dirURL)
				return nil, nil
			}
		}
	}

	for _, suffix := range suffixes {
		for _, method := range methods {
			if preferred != nil && method == preferred.Method && suffix == preferred.Suffix {
				continue
			}
			det, stable, err := s.probeCombo(ctx, dirURL, method, suffix)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				lastErr = err
				continue
			}
			if stable {
				sawStable = true
			}
			if det != nil {
				s.logf("debug", "%s: working probe method=%s suffix=%q tildes=%v pos=%d neg=%d",
					dirURL, det.Method, det.Suffix, det.Tildes, det.Pos, det.Neg)
				return det, nil
			}
		}
	}

	if lastErr != nil && !sawStable {
		return nil, lastErr
	}
	return nil, nil
}

// probeCombo evaluates a single HTTP method + suffix combination.
//
// It first measures a negative baseline with tilde-less wildcard patterns
// containing digits 5-9 ("*7*"), which can never match an 8.3 tilde alias.
// Then it probes "*~1*" .. "*~4*": a status different from the baseline means
// the wildcard matched an existing short name. To rule out servers that reject
// every tilde pattern uniformly (patched behaviour), "*~0*" (which never
// exists) must behave differently from the matching tilde pattern.
//
// stable reports whether the baseline responses were consistent, which lets
// callers trust a "no tildes found" result for an inherited probe.
func (s *Scanner) probeCombo(ctx context.Context, dirURL, method, suffix string) (*Detection, bool, error) {
	neg := 0
	for i := 0; i < 2; i++ {
		n := 5 + rand.Intn(5)
		probeURL := fmt.Sprintf("%s*%d*%s", dirURL, n, suffix)
		res, err := s.client.do(ctx, method, probeURL)
		if err != nil {
			s.logf("debug", "%s: baseline probe %s %s failed: %v", dirURL, method, probeURL, err)
			return nil, false, err
		}
		if isCanonicalRedirect(res, probeURL) {
			// Plain http->https or trailing-slash redirects say nothing about
			// 8.3 names; skip this combination.
			s.logf("debug", "%s: baseline %s suffix=%q %s -> HTTP %d (canonical redirect, skipped)", dirURL, method, suffix, probeURL, res.Status)
			return nil, false, nil
		}
		if i > 0 && res.Status != neg {
			s.logf("debug", "%s: baseline unstable for %s suffix=%q (%d vs %d, skipped)", dirURL, method, suffix, res.Status, neg)
			return nil, false, nil // unstable response, skip this combination
		}
		neg = res.Status
	}
	s.logf("debug", "%s: baseline %s suffix=%q -> HTTP %d", dirURL, method, suffix, neg)

	var tildes []string
	pos := 0
	for i := 1; i <= 4; i++ {
		tilde := fmt.Sprintf("~%d", i)
		probeURL := fmt.Sprintf("%s*~%d*%s", dirURL, i, suffix)
		res, err := s.client.do(ctx, method, probeURL)
		if err != nil {
			s.logf("debug", "%s: tilde check %s %s %s failed: %v", dirURL, method, tilde, probeURL, err)
			return nil, false, err
		}
		if res.Status == neg || isCanonicalRedirect(res, probeURL) {
			s.logf("debug", "%s: tilde check %s %s %s -> HTTP %d (baseline %d, no match)", dirURL, method, tilde, probeURL, res.Status, neg)
			continue
		}
		zeroURL := fmt.Sprintf("%s*~0*%s", dirURL, suffix)
		res0, err := s.client.do(ctx, method, zeroURL)
		if err != nil {
			s.logf("debug", "%s: tilde sanity check %s ~0 %s failed: %v", dirURL, method, zeroURL, err)
			return nil, false, err
		}
		if res0.Status == res.Status || isCanonicalRedirect(res0, zeroURL) {
			s.logf("debug", "%s: tilde check %s %s -> HTTP %d, ~0 sanity -> HTTP %d (rejected)", dirURL, method, tilde, res.Status, res0.Status)
			continue // every tilde behaves the same: not a real 8.3 signal
		}
		s.logf("debug", "%s: tilde check %s %s matched: HTTP %d vs baseline %d (~0 sanity -> HTTP %d)", dirURL, method, tilde, res.Status, neg, res0.Status)
		tildes = append(tildes, tilde)
		pos = res.Status
	}
	if len(tildes) == 0 {
		return nil, true, nil
	}
	return &Detection{
		Method: method,
		Suffix: suffix,
		Tildes: tildes,
		Pos:    pos,
		Neg:    neg,
	}, true, nil
}

// buildCharsets discovers which filename and extension characters actually
// occur behind each tilde. It is a cheap pre-filter that keeps the recursive
// enumeration from trying every character at every position.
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
			if err == nil && res.Status != det.Neg {
				hits[i] = true
			}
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
