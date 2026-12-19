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

	findings atomic.Int64
	files    atomic.Int64
	dirs     atomic.Int64
	resolved atomic.Int64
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
	s := &Scanner{opts: opts, client: c, stats: stats, events: events}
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
	res, err := s.client.do(ctx, "GET", target+".aspx")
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
	if isRedirectStatus(res.Status) && res.Location != "" {
		if base, perr := url.Parse(target); perr == nil {
			if ref, rerr := url.Parse(res.Location); rerr == nil {
				info.Redirect = base.ResolveReference(ref).String()
			}
		}
	}
	if s.events.OnTarget != nil {
		s.events.OnTarget(info)
	}
	sum.Reachable++

	type dirTask struct {
		url    string
		rel    string // relative to target without leading slash, e.g. "admin/"
		depth  int
		prefer *Detection
	}

	queue := []dirTask{{url: target}}
	visited := map[string]bool{strings.ToLower(target): true}
	targetVulnerable := false

	for len(queue) > 0 {
		if ctx.Err() != nil {
			break
		}
		task := queue[0]
		queue = queue[1:]

		di := DetectionInfo{Target: target, URL: task.url, Dir: "/" + task.rel}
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
		if det == nil || !di.Vulnerable || s.opts.DetectOnly {
			continue
		}

		ds := newDirScan(s, target, task.url, task.rel, det, task.depth)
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
}
