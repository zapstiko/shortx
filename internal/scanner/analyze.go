package scanner

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"strings"
)

// sensitiveExtensions are file extensions that commonly hold configuration,
// credentials, backups, source code or data worth flagging.
var sensitiveExtensions = map[string]bool{
	"config": true, "conf": true, "cfg": true, "ini": true, "env": true,
	"bak": true, "old": true, "orig": true, "backup": true, "save": true, "swp": true,
	"zip": true, "rar": true, "7z": true, "tar": true, "gz": true, "tgz": true, "bz2": true, "xz": true, "cab": true,
	"sql": true, "mdb": true, "accdb": true, "db": true, "sqlite": true, "sqlite3": true, "dbf": true, "mdf": true, "ldf": true,
	"log": true, "pem": true, "key": true, "pfx": true, "p12": true, "crt": true, "csr": true, "ppk": true,
	"cs": true, "vb": true, "asax": true, "csproj": true, "vbproj": true, "sln": true, "dll": true, "pdb": true,
}

// sensitiveNameHints flag filenames (files only) whose names suggest secrets,
// configuration, backups or database dumps.
var sensitiveNameHints = []string{
	"password", "passwd", "secret", "credential", "connectionstring",
	"machinekey", "web.config", "appsettings", "global.asax",
	"database", "backup", "dump", "id_rsa", "htpasswd", "apikey", "api_key", "private",
}

// sensitiveShortExt maps 8.3 extension parts of unresolved findings to a
// description of the sensitive file type they suggest.
var sensitiveShortExt = map[string]string{
	"CON": "configuration", "INI": "configuration", "CFG": "configuration", "ENV": "environment",
	"BAK": "backup", "OLD": "backup", "SAV": "backup", "SWP": "backup",
	"ZIP": "archive", "RAR": "archive", "7Z": "archive", "TAR": "archive", "GZ": "archive", "TGZ": "archive", "CAB": "archive",
	"SQL": "database dump", "MDB": "database", "ACC": "database", "DB": "database", "DLL": "binary", "PDB": "debug symbols",
	"LOG": "log file", "PEM": "key material", "KEY": "key material", "PFX": "key material", "P12": "key material", "CRT": "certificate", "PPK": "key material",
	"ASA": "ASP.NET global.asax", "CS": "source code", "VB": "source code",
}

// classifySensitive reports whether a finding should be treated as sensitive,
// with a short human-readable reason. Directories are not classified.
func classifySensitive(f *Finding) (bool, string) {
	if f.Kind == KindDir {
		return false, ""
	}
	if f.Resolved && f.FullName != "" {
		return classifySensitiveName(f.FullName)
	}
	if f.ExtPart == "" {
		return false, ""
	}
	short := strings.ToUpper(strings.TrimPrefix(f.ExtPart, "."))
	if what, ok := sensitiveShortExt[short]; ok {
		return true, what + " file type (." + short + ")"
	}
	return false, ""
}

// classifySensitiveName classifies a known long filename.
func classifySensitiveName(name string) (bool, string) {
	lower := strings.ToLower(name)
	ext := strings.TrimPrefix(path.Ext(lower), ".")
	if sensitiveExtensions[ext] {
		return true, "sensitive extension ." + ext
	}
	for _, hint := range sensitiveNameHints {
		if strings.Contains(lower, hint) {
			return true, "name contains \"" + hint + "\""
		}
	}
	return false, ""
}

// analyzeResponse inspects an HTTP response's headers and body snippet for
// interesting or sensitive information and returns human-readable reasons.
// When sensitive is true and the response is a success status, the exposure of
// the sensitive file is reported as well.
func analyzeResponse(status int, header http.Header, body []byte, sensitive bool) []string {
	var reasons []string
	seen := make(map[string]bool)
	add := func(r string) {
		if r == "" || seen[r] {
			return
		}
		seen[r] = true
		reasons = append(reasons, r)
	}

	if header.Get("X-SourceFiles") != "" {
		add("X-SourceFiles header exposes the server file path")
	}

	lower := strings.ToLower(string(body))
	switch {
	case strings.Contains(lower, "<connectionstrings") || strings.Contains(lower, "connectionstring="):
		add("connection string exposed in response")
	case strings.Contains(lower, "<machinekey") || strings.Contains(lower, "validationkey=") || strings.Contains(lower, "decryptionkey="):
		add("ASP.NET machineKey exposed in response")
	case strings.Contains(lower, "<configuration") &&
		(strings.Contains(lower, "<system.web") || strings.Contains(lower, "<appsettings") || strings.Contains(lower, "<connectionstrings")):
		add("configuration file content exposed in response")
	}

	switch {
	case strings.Contains(lower, "server error in '/' application"),
		strings.Contains(lower, "stack trace"),
		strings.Contains(lower, "system.web.httpunhandledexception"),
		strings.Contains(lower, "system.data.sqlclient"):
		add("ASP.NET error details / stack trace exposed")
	case strings.Contains(lower, "sqlstate["),
		strings.Contains(lower, "ora-0"),
		strings.Contains(lower, "microsoft ole db provider"),
		strings.Contains(lower, "you have an error in your sql syntax"):
		add("database error details exposed")
	}

	if strings.Contains(lower, "[to parent directory]") ||
		strings.Contains(lower, "directory listing for") ||
		strings.Contains(lower, "<title>index of /") ||
		strings.Contains(lower, "directory browsing is enabled") {
		add("directory listing exposed")
	}

	if strings.Contains(lower, "begin rsa private key") ||
		strings.Contains(lower, "begin private key") ||
		strings.Contains(lower, "begin openssh private key") ||
		strings.Contains(lower, "begin ec private key") {
		add("private key material exposed in response")
	}

	if sensitive && (status == http.StatusOK || status == http.StatusPartialContent) {
		add(fmt.Sprintf("sensitive file is accessible (HTTP %d)", status))
	}
	return reasons
}

// inspectResolved fetches a resolved file and analyses its response. It fills
// the finding's status/accessibility fields and returns alerts to emit.
func (s *Scanner) inspectResolved(ctx context.Context, d *dirScan, f *Finding) []Alert {
	res, err := s.client.do(ctx, "GET", f.FullURL)
	if err != nil {
		return nil
	}
	f.HTTPStatus = res.Status
	if res.Status >= 200 && res.Status < 300 {
		f.Accessible = true
	}
	reasons := analyzeResponse(res.Status, res.Header, res.Body, f.Sensitive)
	if len(reasons) == 0 {
		return nil
	}
	kind := AlertInteresting
	if f.Sensitive && f.Accessible {
		kind = AlertSensitive
	}
	return []Alert{{
		Target: d.target,
		URL:    f.FullURL,
		Kind:   kind,
		Reason: strings.Join(reasons, "; "),
		Status: res.Status,
	}}
}
