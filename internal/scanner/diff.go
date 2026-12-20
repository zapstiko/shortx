package scanner

import (
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Verdicts returned by the response differential analysis.
const (
	VerdictConfirmed    = "CONFIRMED"
	VerdictInconclusive = "INCONCLUSIVE"
	VerdictRejected     = "REJECTED"
)

const (
	// maxResponseBodyCapture bounds the body kept in memory for fingerprinting.
	maxResponseBodyCapture = 32 << 10
	// responseSimilarityLimit bounds the normalized body used for token
	// similarity comparison.
	responseSimilarityLimit = 8 << 10
	// responseSimilarityThreshold decides when two differently hashed
	// normalized bodies still count as the same dynamic page.
	responseSimilarityThreshold = 0.95
)

// responseFingerprint is a normalized representation of an HTTP response. It
// combines status, normalized length, body fingerprint and relevant headers so
// differential analysis never relies on status codes or length alone.
type responseFingerprint struct {
	Status     int
	NormLength int    // length of the dynamically normalized body
	RawLength  int    // declared Content-Length or captured body length
	BodyHash   uint64 // FNV-1a hash of the dynamically normalized body
	HeaderHash uint64 // hash of relevant normalized headers
	HeaderInfo string // human-readable relevant headers for diagnostics
	Normalized string // normalized body used for similarity comparison
	Truncated  bool   // body was capped at maxResponseBodyCapture
}

func (f *responseFingerprint) summary() string {
	if f == nil {
		return "none"
	}
	return fmt.Sprintf("status=%d length=%d raw=%d body=%016x headers=[%s]",
		f.Status, f.NormLength, f.RawLength, f.BodyHash, f.HeaderInfo)
}

// responseDiff describes the outcome of comparing two fingerprints.
type responseDiff struct {
	Different     bool
	Reason        string
	Similarity    float64
	StatusChanged bool
	HeaderChanged bool
	LengthChanged bool
	BodyChanged   bool
}

var relevantResponseHeaders = []string{
	"Content-Type",
	"Content-Disposition",
	"Location",
	"Content-Encoding",
	"Content-Range",
	"Content-Language",
	"Allow",
	"Accept-Ranges",
	"Cache-Control",
	"WWW-Authenticate",
	"X-AspNet-Version",
	"X-AspNetMvc-Version",
	"X-Powered-By",
}

var (
	reCSRFToken    = regexp.MustCompile(`(?i)(name\s*=\s*["'](?:__requestverificationtoken|csrf[^"']*|nonce|token|authenticity_token)["'][^>]{0,300}?value\s*=\s*["'])[^"']+`)
	reUUID         = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reISOTimestamp = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	reHTTPDate     = regexp.MustCompile(`\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),? \d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} (?:GMT|UTC)\b`)
	reClockTime    = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
	reLongHex      = regexp.MustCompile(`(?i)\b[0-9a-f]{8,}\b`)
	reLongNumber   = regexp.MustCompile(`\b\d{8,}\b`)
)

// fingerprintResponse builds the differential fingerprint for a response.
func fingerprintResponse(res *httpResult, reqURL string) *responseFingerprint {
	if res == nil {
		return nil
	}
	normalized := normalizeDynamic(string(res.Body), reqURL)
	headerInfo, headerHash := fingerprintHeaders(res.Header, reqURL)
	rawLen := len(res.Body)
	if res.ContentLength >= 0 {
		rawLen = int(res.ContentLength)
	}
	return &responseFingerprint{
		Status:     res.Status,
		NormLength: len(normalized),
		RawLength:  rawLen,
		BodyHash:   hashString(normalized),
		HeaderHash: headerHash,
		HeaderInfo: headerInfo,
		Normalized: normalized,
		Truncated:  res.Truncated,
	}
}

func hashString(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// fingerprintHeaders hashes a curated set of relevant response headers. The
// values are dynamically normalized and volatile headers (Date, Set-Cookie,
// ETag, ...) are intentionally excluded.
func fingerprintHeaders(h http.Header, reqURL string) (string, uint64) {
	if h == nil {
		return "", hashString("")
	}
	parts := make([]string, 0, len(relevantResponseHeaders))
	for _, name := range relevantResponseHeaders {
		values := h.Values(name)
		if len(values) == 0 {
			continue
		}
		cleaned := make([]string, 0, len(values))
		for _, v := range values {
			v = normalizeDynamic(v, reqURL)
			v = strings.ToLower(strings.Join(strings.Fields(v), " "))
			cleaned = append(cleaned, v)
		}
		parts = append(parts, strings.ToLower(name)+"="+strings.Join(cleaned, "|"))
	}
	info := strings.Join(parts, "; ")
	return info, hashString(info)
}

// normalizeDynamic removes request-specific and commonly dynamic values from a
// body or header so identical error/template pages compare equal.
func normalizeDynamic(text, reqURL string) string {
	if text == "" {
		return ""
	}
	for _, v := range requestPathVariants(reqURL) {
		text = strings.ReplaceAll(text, v, "<PATH>")
	}
	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return text
	}
	text = reCSRFToken.ReplaceAllString(text, "${1}<TOKEN>")
	text = reUUID.ReplaceAllString(text, "<UUID>")
	text = reISOTimestamp.ReplaceAllString(text, "<TIMESTAMP>")
	text = reHTTPDate.ReplaceAllString(text, "<DATE>")
	text = reClockTime.ReplaceAllString(text, "<TIME>")
	text = reLongHex.ReplaceAllString(text, "<HEX>")
	text = reLongNumber.ReplaceAllString(text, "<NUM>")
	return text
}

// requestPathVariants returns the request URL/path spellings that a server may
// echo in a response, longest first.
func requestPathVariants(reqURL string) []string {
	u, err := url.Parse(reqURL)
	if err != nil {
		if len(reqURL) > 1 {
			return []string{reqURL}
		}
		return nil
	}
	set := make(map[string]bool)
	add := func(s string) {
		if len(s) > 1 && s != "/" {
			set[s] = true
		}
	}
	add(reqURL)
	add(u.String())
	add(u.RequestURI())
	add(u.EscapedPath())
	add(u.Path)
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// compareFingerprints compares two responses using status, normalized length,
// relevant headers and normalized body fingerprint/similarity.
func compareFingerprints(a, b *responseFingerprint) responseDiff {
	if a == nil || b == nil {
		if a == nil && b == nil {
			return responseDiff{Similarity: 1, Reason: "no response fingerprint"}
		}
		return responseDiff{Different: true, Similarity: 0, Reason: "missing response fingerprint"}
	}
	d := responseDiff{Similarity: 1}
	d.StatusChanged = a.Status != b.Status
	d.HeaderChanged = a.HeaderHash != b.HeaderHash
	d.LengthChanged = a.NormLength != b.NormLength
	d.BodyChanged = a.BodyHash != b.BodyHash
	if d.BodyChanged {
		d.Similarity = bodySimilarity(a.Normalized, b.Normalized)
		if d.Similarity >= responseSimilarityThreshold {
			// The bodies differ only in dynamic tokens that normalization did
			// not catch; treat them as the same response.
			d.BodyChanged = false
			d.LengthChanged = false
		}
	}
	d.Different = d.StatusChanged || d.HeaderChanged || d.LengthChanged || d.BodyChanged
	if d.Different {
		parts := make([]string, 0, 4)
		if d.StatusChanged {
			parts = append(parts, fmt.Sprintf("status %d→%d", a.Status, b.Status))
		}
		if d.LengthChanged {
			parts = append(parts, fmt.Sprintf("normalized length %d→%d", a.NormLength, b.NormLength))
		}
		if d.HeaderChanged {
			parts = append(parts, fmt.Sprintf("relevant headers changed [%s]→[%s]", a.HeaderInfo, b.HeaderInfo))
		}
		if d.BodyChanged {
			parts = append(parts, fmt.Sprintf("body fingerprint %016x→%016x differs (similarity %.2f)", a.BodyHash, b.BodyHash, d.Similarity))
		}
		d.Reason = strings.Join(parts, ", ")
	} else {
		d.Reason = fmt.Sprintf("same response (status=%d length=%d body=%016x headers=[%s] similarity=%.2f)",
			a.Status, a.NormLength, a.BodyHash, a.HeaderInfo, d.Similarity)
	}
	return d
}

// bodySimilarity computes a token-set Dice coefficient over the normalized
// bodies. It is only consulted when the normalized body hashes differ.
func bodySimilarity(a, b string) float64 {
	if a == b {
		return 1
	}
	if a == "" || b == "" {
		return 0
	}
	if len(a) > responseSimilarityLimit {
		a = a[:responseSimilarityLimit]
	}
	if len(b) > responseSimilarityLimit {
		b = b[:responseSimilarityLimit]
	}
	ta := similarityTokens(a)
	tb := similarityTokens(b)
	if len(ta) == 0 || len(tb) == 0 {
		return 0
	}
	if len(ta) > len(tb) {
		ta, tb = tb, ta
	}
	inter := 0
	for tok := range ta {
		if _, ok := tb[tok]; ok {
			inter++
		}
	}
	return 2 * float64(inter) / float64(len(ta)+len(tb))
}

func similarityTokens(s string) map[string]struct{} {
	out := make(map[string]struct{})
	start := -1
	for i := 0; i <= len(s); i++ {
		alnum := false
		if i < len(s) {
			c := s[i]
			alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		}
		if alnum {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			out[strings.ToLower(s[start:i])] = struct{}{}
			start = -1
		}
	}
	return out
}

// matchesAnyFingerprint reports whether fp is indistinguishable from any of the
// supplied control responses.
func matchesAnyFingerprint(fp *responseFingerprint, controls []*responseFingerprint) (bool, string) {
	for _, c := range controls {
		if c == nil || fp == nil {
			continue
		}
		d := compareFingerprints(c, fp)
		if !d.Different {
			return true, d.Reason
		}
	}
	return false, ""
}

// negativeControls returns the known non-existent wildcard controls captured
// during detection (baseline plus impossible-tilde responses).
func (det *Detection) negativeControls() []*responseFingerprint {
	if det == nil {
		return nil
	}
	out := make([]*responseFingerprint, 0, 1+len(det.tildeControls))
	if det.baseline != nil {
		out = append(out, det.baseline)
	}
	for _, c := range det.tildeControls {
		if c != nil && c != det.baseline {
			out = append(out, c)
		}
	}
	return out
}

func (det *Detection) matchesNegative(fp *responseFingerprint) (*responseFingerprint, string, bool) {
	for _, c := range det.negativeControls() {
		d := compareFingerprints(c, fp)
		if !d.Different {
			return c, d.Reason, true
		}
	}
	return nil, "", false
}

func (det *Detection) posFor(tilde string) int {
	if det == nil {
		return 0
	}
	if p, ok := det.posByTilde[tilde]; ok {
		return p
	}
	return det.Pos
}
