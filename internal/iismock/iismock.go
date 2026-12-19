// Package iismock provides an httptest-compatible handler that emulates a
// Microsoft IIS server with 8.3 short names enabled (or patched). It exists
// only to test ShortX end-to-end without touching real systems.
package iismock

import (
	"net/http"
	"strings"
	"sync/atomic"
)

// InvalidMethod is the unregistered HTTP method used by the long-name
// existence oracle. IIS answers 405 for existing paths and 404 for missing
// ones.
const InvalidMethod = "_"

type entry struct {
	long     string
	short    string
	isDir    bool
	body     string
	children []*entry
}

func file(long, short, body string) *entry {
	return &entry{long: long, short: short, body: body}
}

func dir(long, short string, children ...*entry) *entry {
	return &entry{long: long, short: short, isDir: true, children: children}
}

// Server is a mock IIS web root.
//
// Wildcard requests whose filename segment contains "~" are resolved against
// the short names of the entries in the addressed directory: a match returns
// 200, a non-match 404. Wildcard requests without "~" never match. Exact
// requests resolve long names and short names; directories requested without a
// trailing slash redirect to the slash variant. In patched mode every tilde
// wildcard request is rejected with 400, mimicking a server without the flaw.
type Server struct {
	root    *entry
	patched bool
	count   atomic.Int64

	// MethodOracleMode changes how the unregistered "_" method behaves:
	//   0: IIS-like — 405 for existing paths, 404 for missing ones (default)
	//   1: every "_" request is rejected with 400 (auto mode uses the status oracle)
	//   2: 405 only for the site root, 404 everywhere else (the preferred method
	//      oracle confirms no candidates; auto mode falls back to the status oracle)
	// Set it before the server starts serving requests.
	MethodOracleMode int
}

// New returns a mock server populated with a small realistic web root. When
// patched is true, tilde wildcard probes are rejected like a hardened server.
func New(patched bool) *Server {
	root := dir("", "",
		file("web.config", "WEB~1.CON", "web-config"),
		file("default.aspx", "DEFAUL~1.ASP", "default-aspx"),
		file("global.asax", "GLOBAL~1.ASA", "global-asax"),
		file("iisstart.html", "IISSTA~1.HTM", "iisstart"),
		file("test.soap", "TEST~1.SOA", "test-soap"),
		file("redirect.aspx", "REDIRE~1.ASP", "redirect-aspx"),
		file("mobile.aspx", "MOBILE~1.ASP", "mobile-aspx"),
		file("readmefile", "README~1", "readme"),
		dir("administrator", "ADMINI~1",
			file("secret.config", "SECRET~1.CON", "secret-config"),
			dir("backupfiles", "BACKUP~1",
				file("database_backup.bak", "DATABA~1.BAK", "db-backup"),
			),
		),
	)
	return &Server{root: root, patched: patched}
}

// RequestCount returns the number of HTTP requests served so far.
func (m *Server) RequestCount() int64 {
	return m.count.Load()
}

func (m *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.count.Add(1)
	w.Header().Set("Server", "Microsoft-IIS/10.0")

	path := r.URL.Path
	segs := splitPath(path)
	for i, seg := range segs {
		if strings.ContainsAny(seg, "*?") {
			m.serveWildcard(w, segs[:i], seg)
			return
		}
	}
	m.serveExact(w, r, segs, strings.HasSuffix(path, "/"))
}

func (m *Server) serveWildcard(w http.ResponseWriter, dirSegs []string, pattern string) {
	if !strings.Contains(pattern, "~") {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("no tilde wildcard"))
		return
	}
	if m.patched {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("tilde patterns are rejected"))
		return
	}
	dir := m.resolveDir(dirSegs)
	if dir == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	for _, e := range dir.children {
		if wildcardMatch(pattern, e.short) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("matched " + e.short))
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("no match"))
}

// resolveEntry walks segs from the root, matching long and short names
// case-insensitively.
func (m *Server) resolveEntry(segs []string) (*entry, bool) {
	node := m.root
	for _, seg := range segs {
		found := false
		for _, c := range node.children {
			if strings.EqualFold(c.long, seg) || strings.EqualFold(c.short, seg) {
				node = c
				found = true
				break
			}
		}
		if !found {
			return nil, false
		}
	}
	return node, true
}

func (m *Server) resolveDir(segs []string) *entry {
	node, ok := m.resolveEntry(segs)
	if !ok || !node.isDir {
		return nil
	}
	return node
}

func (m *Server) serveExact(w http.ResponseWriter, r *http.Request, segs []string, trailingSlash bool) {
	if r.Method == InvalidMethod {
		switch m.MethodOracleMode {
		case 1:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad method"))
			return
		case 2:
			if len(segs) == 0 && trailingSlash {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		node, ok := m.resolveEntry(segs)
		if !ok || (trailingSlash && !node.isDir) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	node, ok := m.resolveEntry(segs)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
		return
	}
	if node.isDir {
		if !trailingSlash {
			w.Header().Set("Location", r.URL.Path+"/")
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("directory index"))
		return
	}
	// Files are served even when a trailing slash is present, which mirrors
	// the wildcard URL shapes used by the enumeration probes.
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(node.body))
}

func splitPath(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// wildcardMatch emulates how IIS/Windows match wildcard patterns against 8.3
// short names.
//
// Patterns without a dot are matched against the whole short name with glob
// semantics ("*" = any run, "?" = one character). Patterns containing a dot
// additionally support the DOS field matching rule used by the extension
// confirmation probe ("WEB~1*.C" matches "WEB~1.CON").
func wildcardMatch(pattern, name string) bool {
	if globMatch(pattern, name) {
		return true
	}
	if !strings.Contains(pattern, ".") {
		return false
	}
	pn, pe, _ := strings.Cut(pattern, ".")
	sn, se, _ := strings.Cut(name, ".")
	if !globMatch(pn, sn) {
		return false
	}
	if pe == "" {
		return true
	}
	if strings.ContainsAny(pe, "*?") {
		return globMatch(pe, se)
	}
	// DOS pads a short extension pattern with '?' up to three characters, so
	// "C" matches "CON" (and "AS" matches "ASP").
	if len(pe) > 3 {
		return pe == se
	}
	return len(se) >= len(pe) && strings.EqualFold(se[:len(pe)], pe)
}

// globMatch is a case-insensitive glob matcher supporting '*' and '?'.
func globMatch(pattern, name string) bool {
	p := []rune(strings.ToUpper(pattern))
	s := []rune(strings.ToUpper(name))
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star = pi
			mark = si
			pi++
		case star != -1:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
