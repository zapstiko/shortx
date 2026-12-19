package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/zapstiko/shortx/internal/scanner"
	"github.com/zapstiko/shortx/internal/version"
)

// bannerArt is the block letter "SHORTX" logo printed in human mode.
// bannerArt is the "ANSI Shadow" block-letter SHORTX logo printed in human mode.
const bannerArt = `███████╗██╗  ██╗ ██████╗ ██████╗ ████████╗██╗  ██╗
██╔════╝██║  ██║██╔═══██╗██╔══██╗╚══██╔══╝╚██╗██╔╝
███████╗███████║██║   ██║██████╔╝   ██║    ╚███╔╝
╚════██║██╔══██║██║   ██║██╔══██╗   ██║    ██╔██╗
███████║██║  ██║╚██████╔╝██║  ██║   ██║   ██╔╝ ██╗
╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝
`

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "1"
	ansiDim    = "2"
	ansiRed    = "31"
	ansiGreen  = "32"
	ansiYell   = "33"
	ansiBlue   = "34"
	ansiCyan   = "36"
	ansiGrey   = "90"
	ansiBCyan  = "96"
	ansiBGreen = "92"
	ansiBMag   = "95"
	ansiBBlue  = "94"

	// 256-color codes used by the banner: a vivid blue logo and a lighter
	// blue for the author name.
	ansiLogoBlue   = "38;5;69"
	ansiAuthorBlue = "38;5;75"
)

type style struct{ on bool }

func (s style) paint(code, text string) string {
	if !s.on || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + ansiReset
}

// dual builds a colored line for the terminal and a plain line for files.
type dual struct {
	col   strings.Builder
	plain strings.Builder
	st    style
}

func (d *dual) add(s string) {
	d.col.WriteString(s)
	d.plain.WriteString(s)
}

func (d *dual) paint(code, s string) {
	d.col.WriteString(d.st.paint(code, s))
	d.plain.WriteString(s)
}

func (d *dual) line() (string, string) {
	return d.col.String(), d.plain.String()
}

// outConfig configures a reporter.
type outConfig struct {
	stdout  io.Writer
	format  string // "human" or "json"
	color   bool
	quiet   bool
	verbose int
	fullURL bool
	output  string // optional file path
}

type reporter struct {
	cfg   outConfig
	st    style
	json  bool
	mu    sync.Mutex
	out   *bufio.Writer
	file  *os.File
	fileW *bufio.Writer

	lastTargetReachable bool
	sensitiveAlerts     []scanner.Alert
	closed              bool
}

func newReporter(cfg outConfig) (*reporter, error) {
	r := &reporter{
		cfg:  cfg,
		st:   style{on: cfg.color && cfg.format == "human"},
		json: cfg.format == "json",
		out:  bufio.NewWriter(cfg.stdout),
	}
	if cfg.output != "" {
		f, err := os.Create(cfg.output)
		if err != nil {
			return nil, fmt.Errorf("create output file: %w", err)
		}
		r.file = f
		r.fileW = bufio.NewWriter(f)
	}
	return r, nil
}

// Close flushes and closes the output file (if any).
func (r *reporter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	var firstErr error
	if err := r.out.Flush(); err != nil {
		firstErr = err
	}
	if r.fileW != nil {
		if err := r.fileW.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.file != nil {
		if err := r.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// line writes a human-readable line to stdout (colored) and to the output file
// (plain). When force is false the line is suppressed in quiet mode.
func (r *reporter) line(force bool, colored, plain string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.quiet && !force {
		return
	}
	fmt.Fprintln(r.out, colored)
	_ = r.out.Flush()
	if r.fileW != nil {
		fmt.Fprintln(r.fileW, plain)
		_ = r.fileW.Flush()
	}
}

func (r *reporter) emitJSON(force bool, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.quiet && !force {
		return
	}
	fmt.Fprintln(r.out, string(b))
	_ = r.out.Flush()
	if r.fileW != nil {
		fmt.Fprintln(r.fileW, string(b))
		_ = r.fileW.Flush()
	}
}

// JSON event envelopes. The embedded struct's fields are promoted so each
// line is a flat JSON object with a "type" discriminator.
type evTarget struct {
	Type string `json:"type"`
	scanner.TargetInfo
}

type evDetection struct {
	Type string `json:"type"`
	scanner.DetectionInfo
}

type evFinding struct {
	Type string `json:"type"`
	scanner.Finding
}

type evLog struct {
	Type    string `json:"type"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

type evAlert struct {
	Type string `json:"type"`
	scanner.Alert
}

type evSummary struct {
	Type string `json:"type"`
	scanner.Summary
}

// printBanner prints the ASCII logo and taglines in human mode.
func (r *reporter) printBanner() {
	if r.json || r.cfg.quiet {
		return
	}
	for _, ln := range strings.Split(bannerArt, "\n") {
		r.line(true, r.st.paint(ansiLogoBlue, ln), ln)
	}

	// Version and purpose, then the author credit.
	tag := "ShortX v" + version.Version + " · IIS 8.3 short filename enumeration"
	tagCol := r.st.paint(ansiBold, "ShortX v"+version.Version) +
		r.st.paint(ansiDim, " · IIS 8.3 short filename enumeration")
	r.line(true, tagCol, tag)

	by := "by " + version.Author + " · for authorized testing only"
	byCol := r.st.paint(ansiDim, "by ") +
		r.st.paint(ansiAuthorBlue+";1", version.Author) +
		r.st.paint(ansiDim, " · for authorized testing only")
	r.line(true, byCol, by)
	r.line(true, "", "")
}

func (r *reporter) events() scanner.Events {
	return scanner.Events{
		OnTarget:    r.onTarget,
		OnDetection: r.onDetection,
		OnFinding:   r.onFinding,
		OnAlert:     r.onAlert,
		OnDirDone:   r.onDirDone,
		OnLog:       r.onLog,
		OnDone:      r.onDone,
	}
}

func (r *reporter) onTarget(t scanner.TargetInfo) {
	r.mu.Lock()
	r.lastTargetReachable = t.Reachable
	verbose := r.cfg.verbose
	r.mu.Unlock()

	if r.json {
		r.emitJSON(false, evTarget{Type: "target", TargetInfo: t})
		return
	}

	var d dual
	d.st = r.st
	if !t.Reachable {
		d.paint(ansiRed+";1", "[!]")
		d.add(" ")
		d.paint(ansiBold, "Target")
		d.add("   " + t.URL + "  ")
		d.paint(ansiRed, "unreachable: "+t.Error)
		col, plain := d.line()
		r.line(false, col, plain)
		return
	}
	d.paint(ansiBCyan+";1", "[*]")
	d.add(" ")
	d.paint(ansiBold, "Target")
	d.add("   " + t.URL)
	col, plain := d.line()
	r.line(false, col, plain)

	var parts []string
	if t.Server != "" {
		parts = append(parts, t.Server)
	}
	if t.ASPNet != "" {
		parts = append(parts, "ASP.NET v"+t.ASPNet)
	}
	if t.PoweredBy != "" {
		parts = append(parts, "X-Powered-By: "+t.PoweredBy)
	}
	var sd dual
	sd.st = r.st
	sd.add("    ")
	sd.paint(ansiBold, "Server")
	sd.add("   ")
	if len(parts) == 0 {
		sd.paint(ansiGrey, "<unknown>")
	} else {
		srv := strings.Join(parts, " · ")
		sd.add(srv)
		if !strings.Contains(strings.ToLower(srv), "iis") && !strings.Contains(strings.ToLower(srv), "asp") {
			sd.add(" ")
			sd.paint(ansiYell, "[!] not IIS?")
		}
	}
	col, plain = sd.line()
	r.line(false, col, plain)

	if t.Redirect != "" {
		var rd dual
		rd.st = r.st
		if t.RedirectFollowed {
			rd.paint(ansiBCyan+";1", "[i]")
			rd.add(" ")
			rd.paint(ansiDim, "Target redirects to "+t.Redirect+" — scanning it instead")
		} else {
			rd.paint(ansiYell+";1", "[!]")
			rd.add(" ")
			rd.paint(ansiYell, "Target redirects to "+t.Redirect+" — scan that URL instead")
		}
		col, plain = rd.line()
		r.line(false, col, plain)
	}
	if verbose >= 1 && t.Status != 0 {
		r.line(false, r.st.paint(ansiDim, fmt.Sprintf("    Probe status: %d", t.Status)), fmt.Sprintf("    Probe status: %d", t.Status))
	}
}

func (r *reporter) onDetection(d scanner.DetectionInfo) {
	if r.json {
		r.emitJSON(false, evDetection{Type: "detection", DetectionInfo: d})
		return
	}
	r.mu.Lock()
	reachable := r.lastTargetReachable
	verbose := r.cfg.verbose
	r.mu.Unlock()

	root := d.Dir == "/"
	var b dual
	b.st = r.st

	switch {
	case d.Vulnerable:
		if root {
			b.paint(ansiGreen+";1", "[+]")
			b.add(" ")
			b.paint(ansiBGreen+";1", "Vulnerable")
			b.add(fmt.Sprintf("  method=%s suffix=%s tildes=%s match=%d nomatch=%d",
				d.Method, displaySuffix(d.Suffix), strings.Join(d.Tildes, ","), d.StatusPos, d.StatusNeg))
		} else {
			b.paint(ansiBCyan, "[*]")
			b.add(" Scanning " + d.Dir + " ")
			b.paint(ansiDim, fmt.Sprintf("(method=%s, tildes=%s)", d.Method, strings.Join(d.Tildes, ",")))
		}
		col, plain := b.line()
		r.line(false, col, plain)
		if verbose >= 1 {
			r.printCharsets(d)
		}
	case d.Error != "":
		if root && !reachable {
			return // the target itself was already reported as unreachable
		}
		b.paint(ansiRed+";1", "[!]")
		if root {
			b.add(" Detection failed: " + d.Error)
		} else {
			b.add(" " + d.Dir + " detection failed: " + d.Error)
		}
		col, plain := b.line()
		r.line(false, col, plain)
	default:
		if root {
			b.paint(ansiGrey, "[-]")
			b.add(" ")
			b.paint(ansiGrey, "Ignoring target (not IIS-related or not vulnerable: no 8.3 short names found)")
		} else {
			b.paint(ansiGrey, "[-]")
			b.add(" " + d.Dir + " ")
			b.paint(ansiGrey, "ignored (no 8.3 short names found)")
		}
		col, plain := b.line()
		r.line(false, col, plain)
	}
}

func (r *reporter) printCharsets(d scanner.DetectionInfo) {
	for _, tilde := range d.Tildes {
		line := fmt.Sprintf("      %s  file chars: %s   ext chars: %s", tilde, d.FileChars[tilde], d.ExtChars[tilde])
		r.line(false, r.st.paint(ansiDim, line), line)
	}
}

func displaySuffix(s string) string {
	if s == "" {
		return `""`
	}
	return s
}

// styledPattern returns the short-name pattern with uncertainty markers ("?")
// dimmed and the rest bold, plus the plain text.
func styledPattern(pattern string, st style) (string, string) {
	var col strings.Builder
	for _, part := range strings.SplitAfter(pattern, "?") {
		if part == "" {
			continue
		}
		if strings.HasSuffix(part, "?") {
			if body := strings.TrimSuffix(part, "?"); body != "" {
				col.WriteString(st.paint(ansiBold, body))
			}
			col.WriteString(st.paint(ansiDim, "?"))
		} else {
			col.WriteString(st.paint(ansiBold, part))
		}
	}
	return col.String(), pattern
}

func (r *reporter) onFinding(f scanner.Finding) {
	if r.json {
		r.emitJSON(true, evFinding{Type: "finding", Finding: f})
		return
	}

	tagPlain := "[FILE]"
	tagCol := r.st.paint(ansiBCyan+";1", tagPlain)
	if f.Kind == scanner.KindDir {
		tagPlain = "[DIR] "
		tagCol = r.st.paint(ansiBMag+";1", "[DIR] ")
	}

	pathPlain := f.Dir + f.Pattern
	if f.Kind == scanner.KindDir {
		pathPlain += "/"
	}
	patCol, _ := styledPattern(f.Pattern, r.st)
	pathCol := f.Dir + patCol
	if f.Kind == scanner.KindDir {
		pathCol += "/"
	}

	var b dual
	b.st = r.st
	b.add("  ")
	b.col.WriteString(tagCol)
	b.plain.WriteString(tagPlain)
	b.add(" ")
	b.col.WriteString(pathCol)
	b.plain.WriteString(pathPlain)

	if f.Resolved {
		disp := f.FullName
		if f.Kind == scanner.KindDir {
			disp += "/"
		}
		if r.cfg.fullURL && f.FullURL != "" {
			disp = f.FullURL
		}
		b.add("  ")
		b.paint(ansiDim, "->")
		b.add("  ")
		b.paint(ansiBGreen+";1", disp)
	}
	if f.Sensitive {
		b.add("  ")
		b.paint(ansiYell+";1", "[SENSITIVE]")
	}
	col, plain := b.line()
	r.line(true, col, plain)
}

// onDirDone prints a short notice when a directory that tested vulnerable
// produced no findings, so it is clear enumeration ran (and may have been
// filtered or unstable) instead of looking skipped.
func (r *reporter) onDirDone(d scanner.DirSummary) {
	if r.json || d.Findings > 0 {
		return
	}
	line := fmt.Sprintf("[-] No directories or files found in %s (server may be filtered or unstable)", d.Dir)
	r.line(false, r.st.paint(ansiGrey, line), line)
}

// onAlert reports interesting/sensitive response observations; sensitive
// alerts are remembered for the final summary list.
func (r *reporter) onAlert(a scanner.Alert) {
	if r.json {
		r.emitJSON(true, evAlert{Type: "alert", Alert: a})
		return
	}
	if a.Kind == scanner.AlertSensitive {
		r.mu.Lock()
		r.sensitiveAlerts = append(r.sensitiveAlerts, a)
		r.mu.Unlock()
	}

	code := ansiYell + ";1"
	label := "Interesting"
	if a.Kind == scanner.AlertSensitive {
		code = ansiRed + ";1"
		label = "Sensitive"
	}
	var b dual
	b.st = r.st
	b.paint(code, "[!] "+label)
	b.add(" ")
	b.paint(ansiBold, a.URL)
	b.add("  ")
	b.paint(ansiYell, "— "+a.Reason)
	col, plain := b.line()
	r.line(true, col, plain)
}

func (r *reporter) onLog(l scanner.LogEntry) {
	show := false
	switch l.Level {
	case "trace":
		show = r.cfg.verbose >= 2
	case "debug":
		show = r.cfg.verbose >= 1
	default:
		show = r.cfg.verbose >= 1
	}
	if !show {
		return
	}
	if r.json {
		r.emitJSON(false, evLog{Type: "log", Level: l.Level, Message: l.Message})
		return
	}
	line := "  [" + l.Level + "] " + l.Message
	r.line(false, r.st.paint(ansiDim, line), line)
}

func (r *reporter) onDone(s scanner.Summary) {
	if r.json {
		r.emitJSON(false, evSummary{Type: "summary", Summary: s})
		return
	}

	dur := fmt.Sprintf("%.2fs", float64(s.DurationMs)/1000)

	// List sensitive findings with their full URLs before the summary.
	r.mu.Lock()
	sens := append([]scanner.Alert(nil), r.sensitiveAlerts...)
	r.mu.Unlock()
	if len(sens) > 0 {
		r.line(false, "", "")
		header := fmt.Sprintf("[!] Sensitive findings (%d):", len(sens))
		r.line(false, r.st.paint(ansiRed+";1", header), header)
		for _, a := range sens {
			r.line(false, "    "+r.st.paint(ansiBold, a.URL)+r.st.paint(ansiYell, "  — "+a.Reason), fmt.Sprintf("    %s  — %s", a.URL, a.Reason))
		}
	}

	var b dual
	b.st = r.st
	b.add("")
	b.paint(ansiBCyan+";1", "[*]")
	b.add(" ")
	b.paint(ansiBold, "Finished")
	b.add(fmt.Sprintf(" in %s · targets=%d vulnerable=%d skipped=%d findings=%d (files=%d dirs=%d resolved=%d) sensitive=%d alerts=%d requests=%d retries=%d errors=%d",
		dur, s.Targets, s.Vulnerable, s.Skipped, s.Findings, s.Files, s.Dirs, s.Resolved, s.Sensitive, s.Alerts, s.Requests, s.Retries, s.Errors))

	r.line(false, "", "")
	col, pl := b.line()
	r.line(false, col, pl)
}

// isTerminal reports whether w is a character device (a TTY).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// colorsEnabled decides whether ANSI colors should be used for stdout.
func colorsEnabled(w io.Writer, format string, noColor bool) bool {
	if noColor || format != "human" {
		return false
	}
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return isTerminal(w)
}
