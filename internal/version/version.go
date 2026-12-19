// Package version holds build-time version information for ShortX.
package version

// Author identifies the creator of ShortX in banners and help text.
const Author = "Abu Raihan Biswas (@zapstiko)"

// These values may be overridden at build time via -ldflags, e.g.
//
//	go build -ldflags "-X github.com/zapstiko/shortx/internal/version.Version=1.0.2"
var (
	// Version is the semantic version of ShortX.
	Version = "1.3.0"
	// Commit is the git commit the binary was built from (optional).
	Commit = ""
	// Date is the build date (optional).
	Date = ""
)

// String returns a human friendly version string.
func String() string {
	v := "ShortX v" + Version
	if Commit != "" {
		v += " (" + Commit + ")"
	}
	return v
}
