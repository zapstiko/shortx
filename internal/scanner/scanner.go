package scanner

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Scanner orchestrates detection, enumeration and long-name resolution.
type Scanner struct {
	opts   Options
	client *client
	stats  *clientStats
	events Events
	index  *wordIndex

	findings  atomic.Int64
	files     atomic.Int64
	dirs      atomic.Int64
	resolved  atomic.Int64
	sensitive atomic.Int64
	alerts    atomic.Int64

	alertMu    sync.Mutex
	seenAlerts map[string]bool
}

// New creates a Scanner from opts. Call Close when the scanner is no longer
// needed to release idle connections.
func New(opts Options, events Events) (*Scanner, error) {
	if err := opts.Normalize(); err != nil {
		return nil, err
	}
	stats := &clientStats{}
	c, err := newClient(&opts, stats)
	if err != nil {
		return nil, err
	}
	s := &Scanner{opts: opts, client: c, stats: stats, events: events, seenAlerts: make(map[string]bool)}
	if c.proxyCA != "" {
		s.logf("debug", "trusted interception CA %q from proxy (http://burp/cert)", c.proxyCA)
	}
	if opts.Autocomplete != AutocompleteNone {
		idx, err := loadWordIndex(opts.Wordlists, !opts.NoBuiltinWordlist)
		if err != nil {
			c.close()
			return nil, err
		}
		s.index = idx
	}
	if events.OnLog != nil {
		c.trace = func(format string, args ...any) {
			events.OnLog(LogEntry{Level: "trace", Message: fmt.Sprintf(format, args...)})
		}
	}
	return s, nil
}

// Close releases idle HTTP connections.
func (s *Scanner) Close() {
	s.client.close()
}

func (s *Scanner) logf(level, format string, args ...any) {
	if s.events.OnLog != nil {
		s.events.OnLog(LogEntry{Level: level, Message: fmt.Sprintf(format, args...)})
	}
}

func (s *Scanner) recordFinding(f Finding) {
	s.findings.Add(1)
	if f.Kind == KindDir {
		s.dirs.Add(1)
	} else {
		s.files.Add(1)
	}
	if f.Resolved {
		s.resolved.Add(1)
	}
}

// recordAlert de-duplicates and emits an interesting/sensitive observation.
func (s *Scanner) recordAlert(a Alert) {
	if a.Target == "" || a.URL == "" || a.Reason == "" {
		return
	}
	key := a.Kind + "\x00" + strings.ToLower(a.URL) + "\x00" + a.Reason
	s.alertMu.Lock()
	if s.seenAlerts[key] {
		s.alertMu.Unlock()
		return
	}
	s.seenAlerts[key] = true
	s.alertMu.Unlock()

	s.alerts.Add(1)
	s.logf("debug", "%s: %s alert: %s (%s)", a.Target, a.Kind, a.URL, a.Reason)
	if s.events.OnAlert != nil {
		s.events.OnAlert(a)
	}
}

// Scan runs the scanner against targets and returns a summary. Targets may be
// host names or URLs; NormalizeTarget is applied to each of them. The context
// can be cancelled to stop the scan early.
func (s *Scanner) Scan(ctx context.Context, targets []string) Summary {
	start := time.Now()
	var sum Summary
	for _, raw := range targets {
		if ctx.Err() != nil {
			break
		}
		sum.Targets++
		target, err := NormalizeTarget(raw)
		if err != nil {
			s.logf("warn", "%v", err)
			if s.events.OnTarget != nil {
				s.events.OnTarget(TargetInfo{URL: raw, Error: err.Error()})
			}
			continue
		}
		s.scanTarget(ctx, target, &sum)
	}

	sum.Findings = int(s.findings.Load())
	sum.Files = int(s.files.Load())
	sum.Dirs = int(s.dirs.Load())
	sum.Resolved = int(s.resolved.Load())
	sum.Sensitive = int(s.sensitive.Load())
	sum.Alerts = int(s.alerts.Load())
	sum.Requests = s.stats.requests.Load()
	sum.Retries = s.stats.retries.Load()
	sum.Errors = s.stats.errors.Load()
	sum.DurationMs = time.Since(start).Milliseconds()
	if s.events.OnDone != nil {
		s.events.OnDone(sum)
	}
	return sum
}

// scanTarget processes one target: it fingerprints the server and then walks
// the directory queue (root first, discovered directories afterwards).
func (s *Scanner) scanTarget(ctx context.Context, target string, sum *Summary) {
	info := TargetInfo{URL: target}

	// Fingerprint the target. If the probe is redirected to the same path (for
	// example http -> https, or a canonical host), follow it for a few hops and
	// scan the final base URL. Plain redirects must not be mistaken for 8.3
	// short-name matches by the detection stage.
	base := target
	probeURL := base + ".aspx"
	var res *httpResult
	var err error
	followed := false
	for hop := 0; hop < 3; hop++ {
		res, err = s.client.do(ctx, "GET", probeURL)
		if err != nil || !isRedirectStatus(res.Status) {
			break
		}
		next, ok := redirectBase(base, res.Location)
		if !ok || next == base {
			break
		}
		base = next
		probeURL = base + ".aspx"
		followed = true
	}
	if err != nil {
		info.Error = err.Error()
		if s.events.OnTarget != nil {
			s.events.OnTarget(info)
		}
		if s.events.OnDetection != nil {
			s.events.OnDetection(DetectionInfo{Target: target, URL: target, Dir: "/", Error: err.Error()})
		}
		return
	}
	info.Reachable = true
	info.Status = res.Status
	info.Server = strings.Join(res.Header.Values("Server"), ", ")
	info.ASPNet = res.Header.Get("X-AspNet-Version")
	info.PoweredBy = res.Header.Get("X-Powered-By")
	if followed {
		info.Redirect = base
		info.RedirectFollowed = true
	} else if isRedirectStatus(res.Status) && res.Location != "" {
		// A redirect that could not be turned into a scan base: report the
		// resolved Location so the user can scan it manually.
		if b, perr := url.Parse(probeURL); perr == nil {
			if ref, rerr := url.Parse(res.Location); rerr == nil {
				info.Redirect = b.ResolveReference(ref).String()
			}
		}
	}
	if s.events.OnTarget != nil {
		s.events.OnTarget(info)
	}
	sum.Reachable++

	// Inspect the fingerprint response for interesting details (exposed stack
	// traces, directory listings, X-SourceFiles headers, ...).
	if reasons := analyzeResponse(res.Status, res.Header, res.Body, false); len(reasons) > 0 {
		s.recordAlert(Alert{
			Target: base,
			URL:    probeURL,
			Kind:   AlertInteresting,
			Reason: strings.Join(reasons, "; "),
			Status: res.Status,
		})
	}

	type dirTask struct {
		url    string
		rel    string // relative to target without leading slash, e.g. "admin/"
		depth  int
		prefer *Detection
	}

	queue := []dirTask{{url: base}}
	visited := map[string]bool{strings.ToLower(base): true}
	targetVulnerable := false
	rootIgnored := false

	for len(queue) > 0 {
		if ctx.Err() != nil {
			break
		}
		task := queue[0]
		queue = queue[1:]

		di := DetectionInfo{Target: base, URL: task.url, Dir: "/" + task.rel}
		det, derr := s.detect(ctx, task.url, task.prefer)
		if ctx.Err() != nil {
			break
		}
		if derr != nil {
			di.Error = derr.Error()
		}
		if det != nil {
			det.FileChars, det.ExtChars = s.buildCharsets(ctx, task.url, det)
			if ctx.Err() != nil {
				break
			}
			s.applyCharsetFallback(task.url, det)
			di.Vulnerable = true
			di.Method = det.Method
			di.Suffix = det.Suffix
			di.Tildes = det.Tildes
			di.StatusPos = det.Pos
			di.StatusNeg = det.Neg
			di.FileChars = det.FileChars
			di.ExtChars = det.ExtChars
			if !targetVulnerable {
				targetVulnerable = true
				sum.Vulnerable++
			}
			s.logf("debug", "%s: vulnerable (method=%s suffix=%q tildes=%v pos=%d neg=%d fileChars=%v extChars=%v)",
				task.url, det.Method, det.Suffix, det.Tildes, det.Pos, det.Neg, det.FileChars, det.ExtChars)
		}
		if s.events.OnDetection != nil {
			s.events.OnDetection(di)
		}
		if det == nil && derr == nil && task.depth == 0 {
			// Not IIS-related or not vulnerable: ignore this target.
			rootIgnored = true
		}
		if det == nil || !di.Vulnerable || s.opts.DetectOnly {
			continue
		}

		ds := newDirScan(s, base, task.url, task.rel, det, task.depth)
		var wg sync.WaitGroup
		for _, tilde := range det.Tildes {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(t string) {
				defer wg.Done()
				ds.enumFile(ctx, "", t)
			}(tilde)
		}
		wg.Wait()

		if s.events.OnDirDone != nil {
			s.events.OnDirDone(DirSummary{
				Target:   base,
				URL:      task.url,
				Dir:      "/" + task.rel,
				Depth:    task.depth,
				Findings: int(ds.emitted.Load()),
				Dirs:     len(ds.dirs),
			})
		}

		if s.opts.NoRecurse || task.depth >= s.opts.MaxDepth {
			continue
		}
		for _, ref := range ds.dirs {
			childURL := task.url + ref.escaped + "/"
			key := strings.ToLower(childURL)
			if visited[key] {
				continue
			}
			visited[key] = true
			queue = append(queue, dirTask{
				url:    childURL,
				rel:    task.rel + ref.display + "/",
				depth:  task.depth + 1,
				prefer: det,
			})
		}
	}
	if rootIgnored && !targetVulnerable {
		sum.Skipped++
	}
}

// applyCharsetFallback replaces empty character sets with the full configured
// sets. Detection can succeed while the character-set probes are filtered or
// unstable (for example behind a WAF); without this fallback enumeration would
// silently do nothing for a target that was reported vulnerable.
func (s *Scanner) applyCharsetFallback(dirURL string, det *Detection) {
	for _, tilde := range det.Tildes {
		fileEmpty := det.FileChars[tilde] == ""
		extEmpty := det.ExtChars[tilde] == ""
		if fileEmpty {
			det.FileChars[tilde] = s.opts.Chars
			s.logf("warn", "%s: no filename characters discovered for %s; falling back to the full character set", dirURL, tilde)
		}
		if extEmpty && fileEmpty {
			// Only fall back for extensions when the whole character discovery
			// produced nothing; an empty extension set alone usually just means
			// there are no files with extensions.
			det.ExtChars[tilde] = s.opts.ExtChars
			s.logf("warn", "%s: no extension characters discovered for %s; falling back to the full character set", dirURL, tilde)
		}
	}
}

// redirectBase derives a scan base URL from a fingerprint redirect Location.
// For example, a probe for http://host/.aspx redirected to https://host/.aspx
// yields https://host/. It returns false when the redirect does not point to
// the same base path (e.g. a redirect to /login).
func redirectBase(base, location string) (string, bool) {
	if location == "" {
		return "", false
	}
	probe, err := url.Parse(base + ".aspx")
	if err != nil {
		return "", false
	}
	ref, err := url.Parse(location)
	if err != nil {
		return "", false
	}
	t := probe.ResolveReference(ref)
	if t.Host == "" || (t.Scheme != "http" && t.Scheme != "https") {
		return "", false
	}
	basePath := strings.TrimSuffix(probe.Path, ".aspx")
	if basePath == "" {
		basePath = "/"
	}
	p := t.Path
	switch {
	case strings.HasSuffix(strings.ToLower(p), ".aspx"):
		p = p[:len(p)-len(".aspx")]
	case p == "" || p == "/":
		p = "/"
	case strings.EqualFold(strings.TrimSuffix(p, "/"), strings.TrimSuffix(basePath, "/")):
		p = basePath
	default:
		return "", false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	next := (&url.URL{Scheme: strings.ToLower(t.Scheme), Host: t.Host, Path: p}).String()
	if next == base {
		return "", false
	}
	return next, true
}
