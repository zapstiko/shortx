package scanner

import (
	_ "embed"
	"fmt"
	"os"
	"strings"
)

//go:embed wordlist.txt
var builtinWordlist string

//go:embed extensions.txt
var extensionList string

// wordCandidate is a long filename that produces an 8.3 short name.
type wordCandidate struct {
	Name     string // long filename, e.g. "web.config"
	ShortExt string // upper-case short extension without dot, max 3 chars
}

// extOption is one built-in file extension used for name mixing.
type extOption struct {
	Ext   string // lower-case extension without dot, e.g. "aspx"
	Short string // 8.3 short extension part (upper-case, max 3 chars), e.g. "ASP"
}

// wordIndex maps possible short filename parts to long filename candidates.
type wordIndex struct {
	byBase   map[string][]wordCandidate
	stems    map[string][]string // short 8.3 base -> filename stems (insertion order)
	exts     []extOption         // built-in IIS extensions in priority order
	seen     map[string]bool
	stemSeen map[string]bool
	extSeen  map[string]bool
	count    int
}

// loadWordIndex builds the candidate index from the embedded wordlist, the
// built-in IIS extension list and any extra user supplied wordlists.
func loadWordIndex(extraPaths []string, includeBuiltin bool) (*wordIndex, error) {
	idx := &wordIndex{
		byBase:   make(map[string][]wordCandidate),
		stems:    make(map[string][]string),
		seen:     make(map[string]bool),
		stemSeen: make(map[string]bool),
		extSeen:  make(map[string]bool),
	}
	if includeBuiltin {
		idx.addText(builtinWordlist)
		idx.addExtensions(extensionList)
	}
	for _, p := range extraPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read wordlist %q: %w", p, err)
		}
		idx.addText(string(data))
	}
	return idx, nil
}

func (idx *wordIndex) addText(text string) {
	text = strings.TrimPrefix(text, "\ufeff")
	for _, line := range strings.Split(text, "\n") {
		idx.addWord(line)
	}
}

func (idx *wordIndex) addWord(raw string) {
	name := normalizeWord(raw)
	if name == "" {
		return
	}
	lower := strings.ToLower(name)
	if idx.seen[lower] {
		return
	}
	if !isASCII(name) {
		// Short names for non-ASCII filenames are generated differently
		// (checksum aliases); skip them rather than guess.
		return
	}
	base, ext, ok := splitWord(name)
	if !ok {
		return
	}
	// Every wordlist entry contributes its filename stem for extension mixing,
	// including names that already fit in 8.3 format (for example
	// "index.html" provides the stem "index" which can be combined with
	// "aspx" into "index.aspx").
	idx.addStem(base)
	shortBase, shortExt, needed, ok := shortNameParts(base, ext)
	if !ok || !needed || shortBase == "" {
		// The name already fits in 8.3 format, so Windows never creates a
		// tilde alias for it.
		return
	}
	idx.seen[lower] = true
	idx.byBase[shortBase] = append(idx.byBase[shortBase], wordCandidate{Name: name, ShortExt: shortExt})
	idx.count++
}

// stemKey returns the 8.3 filename part that any "stem.extension" combination
// would produce, or false when the stem contains characters that cannot appear
// in a filename.
func stemKey(base string) (string, bool) {
	ub := strings.ToUpper(base)
	if ub == "" || hasInvalidWinChars(ub) {
		return "", false
	}
	tb := shortReplacer.Replace(ub)
	if tb == "" {
		return "", false
	}
	if len(tb) > 6 {
		tb = tb[:6]
	}
	return tb, true
}

// addStem records a filename stem (a wordlist entry without its extension)
// under the 8.3 short base it would produce.
func (idx *wordIndex) addStem(base string) {
	key, ok := stemKey(base)
	if !ok {
		return
	}
	if idx.stems == nil {
		idx.stems = make(map[string][]string)
	}
	if idx.stemSeen == nil {
		idx.stemSeen = make(map[string]bool)
	}
	dedupe := key + "\x00" + strings.ToLower(base)
	if idx.stemSeen[dedupe] {
		return
	}
	idx.stemSeen[dedupe] = true
	idx.stems[key] = append(idx.stems[key], base)
}

// addExtensions parses a built-in extension list: one lower-case extension per
// line without the leading dot; blank lines and # comments are ignored.
func (idx *wordIndex) addExtensions(text string) {
	if idx.extSeen == nil {
		idx.extSeen = make(map[string]bool)
	}
	text = strings.TrimPrefix(text, "\ufeff")
	for _, line := range strings.Split(text, "\n") {
		e := strings.TrimSpace(line)
		if e == "" || strings.HasPrefix(e, "#") {
			continue
		}
		e = strings.ToLower(strings.TrimPrefix(e, "."))
		if e == "" || !isASCII(e) || strings.ContainsAny(e, " \t./\\") || hasInvalidWinChars(strings.ToUpper(e)) {
			continue
		}
		if idx.extSeen[e] {
			continue
		}
		short := shortReplacer.Replace(strings.ToUpper(e))
		if short == "" {
			continue
		}
		if len(short) > 3 {
			short = short[:3]
		}
		idx.extSeen[e] = true
		idx.exts = append(idx.exts, extOption{Ext: e, Short: short})
	}
}

// normalizeWord reduces a raw wordlist line to a bare filename: comments,
// quotes, paths, query strings and parameters are stripped.
func normalizeWord(raw string) string {
	w := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if w == "" || strings.HasPrefix(w, "#") || strings.HasPrefix(w, "//") {
		return ""
	}
	w = strings.Trim(w, `"'`)
	if i := strings.IndexAny(w, "?;#&\r\n\t"); i >= 0 {
		w = w[:i]
	}
	w = strings.TrimRight(w, `/\`)
	if i := strings.LastIndexAny(w, `/\`); i >= 0 {
		w = w[i+1:]
	}
	w = strings.TrimSpace(w)
	w = strings.TrimRight(w, ".") // Windows strips trailing dots
	if w == "" {
		return ""
	}
	return w
}

// splitWord splits "base.ext" at the last dot. Leading-dot names such as
// ".htaccess" keep their whole name as the base.
func splitWord(name string) (base, ext string, ok bool) {
	base, ext = name, ""
	if i := strings.LastIndex(name, "."); i > 0 && i < len(name)-1 {
		base, ext = name[:i], name[i+1:]
	}
	if base == "" {
		return "", "", false
	}
	return base, ext, true
}

// shortReplacer implements the Windows 8.3 character translation rules: spaces
// and dots are removed and the special characters : + , ; = [ ] become
// underscores. Its output is used for matching candidates against short names.
var shortReplacer = strings.NewReplacer(
	" ", "", ".", "", ":", "_", "+", "_", ",", "_", ";", "_", "=", "_", "[", "_", "]", "_",
)

// shortNameParts computes the 8.3 short name (without the "~N" tail) that
// Windows would generate for a filename. needed is false when the long name
// already fits the 8.3 limits and therefore has no tilde alias. This covers the
// standard prefix/~N form; Windows' hex checksum aliases (used when more than
// four names collide) are not predicted here.
func shortNameParts(base, ext string) (shortBase, shortExt string, needed, ok bool) {
	ub := strings.ToUpper(base)
	ue := strings.ToUpper(ext)
	if hasInvalidWinChars(ub) || hasInvalidWinChars(ue) {
		return "", "", false, false
	}
	tb := shortReplacer.Replace(ub)
	te := shortReplacer.Replace(ue)
	if tb == "" {
		return "", "", false, false
	}
	needed = len(ub) > 8 || len(ue) > 3 || ub != tb || ue != te
	shortBase, shortExt = tb, te
	if len(shortBase) > 6 {
		shortBase = shortBase[:6]
	}
	if len(shortExt) > 3 {
		shortExt = shortExt[:3]
	}
	return shortBase, shortExt, needed, true
}

func hasInvalidWinChars(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch < 0x20 || ch == 0x7f {
			return true
		}
		if strings.IndexByte(`<>:"/\|?*`, ch) >= 0 {
			return true
		}
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// candidates returns long filename candidates matching a discovered short
// filename part and extension part. extPart may be empty (no extension) or a
// partial extension such as ".AS" or ".ASP".
func (idx *wordIndex) candidates(filePart, extPart string) []wordCandidate {
	list := idx.byBase[strings.ToUpper(filePart)]
	if len(list) == 0 {
		return nil
	}
	var out []wordCandidate
	if extPart == "" {
		// Only candidates without an extension can have produced a short name
		// with no extension part.
		for _, c := range list {
			if c.ShortExt == "" {
				out = append(out, c)
			}
		}
		return out
	}
	want := strings.ToUpper(strings.TrimPrefix(extPart, "."))
	for _, c := range list {
		if strings.HasPrefix(c.ShortExt, want) {
			out = append(out, c)
		}
	}
	return out
}

// candidatesWithExtensions returns the direct wordlist candidates for a short
// name and, for findings with an extension, additional candidates created by
// combining matching filename stems with the built-in IIS extensions whose 8.3
// short form matches the discovered extension part. For example, a finding of
// TEST~1.SOA can yield "test.soap" even when only the stem "test" is in the
// wordlist.
func (idx *wordIndex) candidatesWithExtensions(filePart, extPart string) []wordCandidate {
	base := idx.candidates(filePart, extPart)
	if extPart == "" || len(idx.exts) == 0 {
		return base
	}
	stems := idx.stems[strings.ToUpper(filePart)]
	if len(stems) == 0 {
		return base
	}
	wantExt := strings.ToUpper(strings.TrimPrefix(extPart, "."))
	seen := make(map[string]bool, len(base)+len(stems)*2)
	for _, c := range base {
		seen[strings.ToLower(c.Name)] = true
	}
	out := base
	for _, stem := range stems {
		for _, ext := range idx.exts {
			if !strings.HasPrefix(ext.Short, wantExt) {
				continue
			}
			name := stem + "." + ext.Ext
			lower := strings.ToLower(name)
			if seen[lower] {
				continue
			}
			seen[lower] = true
			out = append(out, wordCandidate{Name: name, ShortExt: ext.Short})
		}
	}
	return out
}
