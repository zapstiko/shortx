// Command shortx is an IIS 8.3 short filename enumeration tool.
//
// It detects whether a Microsoft IIS web server exposes Windows 8.3 short
// names through the tilde (~) character, enumerates them recursively and
// attempts to resolve the long filenames from a wordlist.
//
// ShortX is intended for authorized security testing only.
package main

import (
	"os"

	"github.com/zapstiko/shortx/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
