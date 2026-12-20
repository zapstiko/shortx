<div align="center">

# ShortX

**IIS 8.3 short filename enumeration tool written in Go**

[![CI](https://github.com/zapstiko/shortx/actions/workflows/ci.yml/badge.svg)](https://github.com/zapstiko/shortx/actions/workflows/ci.yml)
[![Release](https://github.com/zapstiko/shortx/actions/workflows/release.yml/badge.svg)](https://github.com/zapstiko/shortx/actions/workflows/release.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zapstiko/shortx.svg)](https://pkg.go.dev/github.com/zapstiko/shortx)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

</div>

ShortX detects Microsoft IIS web servers that expose Windows 8.3 short
filenames through the tilde (`~`) character, enumerates those short names
recursively (for example `WEB~1.CON`, `DEFAUL~1.ASP` or `ADMINI~1`), and tries
to resolve them back to their full filenames (`web.config`, `default.aspx`,
`administrator`) using a wordlist and live existence checks.

It is a single binary with **zero third-party dependencies**; release builds
are statically linked (`CGO_ENABLED=0`).

> **Legal notice:** ShortX is provided for authorized security testing,
> penetration tests, CTFs and educational use only. Only run it against
> systems you own or have explicit written permission to test. Unauthorized
> scanning may violate computer misuse laws.

## Features

- **Differential vulnerability detection** — finds a working HTTP method and
  path suffix for wildcard probes, then calibrates multiple non-existent
  tilde-less baselines, impossible-tilde controls (`~0`, `~9`) and a random
  non-existent prefix control. Candidate tilde responses must differ reliably
  from all controls across repeated observations using status, normalized
  length, relevant headers and a dynamically normalized body fingerprint.
  Every result is classified `CONFIRMED`, `INCONCLUSIVE` or `REJECTED`;
  servers returning identical responses for all requests are reported as
  `INCONCLUSIVE` (detection limitation) instead of producing false positives.
  Plain `http → https` or trailing-slash redirects are never mistaken for 8.3
  matches, and same-path redirects on the fingerprint probe are followed
  automatically so the upgraded URL is enumerated.
- **Adaptive character sets** — discovers which filename and extension
  characters actually exist before brute-forcing, which keeps the request count
  low.
- **Full enumeration** — recovers filename parts (up to 6 characters) and
  extension parts (up to 3 characters) with `?` uncertainty markers when the
  limits are reached; handles multiple tilde buckets.
- **Directory recursion** — classifies findings as files or directories and
  recursively scans discovered directories (configurable depth).
- **Skip non-targets** — after detection, targets that are not IIS-related or
  not vulnerable are ignored (counted as `skipped`) and the scan moves on.
- **Long-name resolution** — maps short names back to full filenames using a
  built-in wordlist (24,000+ usable candidates covering common IIS / ASP.NET
  files, directories, backups and admin paths), extra custom wordlists, an
  existence oracle (`_` HTTP method `405` check, or status-code comparison),
  and **extension mixing** against 660+ IIS / web file extensions (for example stem
  `test` + `soap` → `test.soap`).
- **Tor support** — `--tor` routes every request through Tor's SOCKS5 proxy
  (default `127.0.0.1:9050`; use `--tor-proxy 127.0.0.1:9150` for Tor Browser)
  with DNS resolved through the proxy, which helps avoid IP blocks.
- **Multiple targets** — pass URLs as arguments, with `-u/--url` or
  `-a/--add-url`, or load them from files with `-l/--list` or `@targets.txt`.
- **Confirmed findings by default** — terminal output shows only confirmed
  findings whose full filename/URL was resolved, each marked `[FOUND]`.
  Unresolved or partially identified short-name candidates appear only in
  verbose mode (`-v`), which also logs every HTTP request/response, tilde
  check, discovered candidate and long-name resolution attempt.
- **Flexible output** — colored human-readable output, NDJSON event stream
  (`--format json`) and optional output file (`-o`).
- **Practical for real engagements** — custom headers, cookies, Basic auth,
  proxy support, TLS verification skip, retries, concurrency limit, graceful
  interruption and adjustable `--patience` thoroughness.
- **Built-in self-update** — `shortx --update` fetches the latest GitHub
  release, verifies its SHA-256 checksum and replaces the installed binary in
  place (keeping the previous one as `shortx.old`, or `shortx.exe.old` on
  Windows).
- **Tested end-to-end** — unit tests plus an emulated IIS server exercising
  detection, enumeration, recursion and resolution.

## Installation

### Pre-built binaries

Download the latest archive for your OS/architecture from the
[Releases](https://github.com/zapstiko/shortx/releases) page.

### With Go

```bash
go install github.com/zapstiko/shortx@latest
```

### From source

```bash
git clone https://github.com/zapstiko/shortx.git
cd shortx
go build -o shortx .
# or: make build
```

### Updating

```bash
shortx --update    # or: shortx -U
```

`--update` replaces the binary that is currently running, wherever it is
installed (`~/go/bin/shortx`, `/usr/local/bin/shortx`,
`%USERPROFILE%\go\bin\shortx.exe` on Windows, …):

1. queries the latest release on GitHub,
2. downloads `shortx_<version>_<os>_<arch>.tar.gz` for the current platform
   together with `checksums.txt`,
3. verifies the archive's SHA-256 checksum (the update is refused on mismatch
   or when no checksum entry exists),
4. swaps the binary into place and keeps the previous version next to it as
   `<binary>.old` (`shortx.old`, or `shortx.exe.old` on Windows) for manual
   rollback.

`--update` always converges on the latest GitHub release: a build that is older
than the release, or newer than it (for example a local development build or a
build installed with `go install`), is replaced by the official release binary.

If ShortX is installed in a write-protected directory, re-run with elevated
privileges (for example `sudo "$(command -v shortx)" --update`). Set
`GITHUB_TOKEN` (or `GH_TOKEN`) to avoid the unauthenticated GitHub API rate
limit, and pass `--proxy URL` when GitHub is only reachable through a proxy.
If the installed version is already the latest, the command exits successfully
without changing anything.

## Quick start

```bash
# Full scan (detect, enumerate, resolve full names, recurse into directories)
shortx http://target.example/

# Scan a sub-application
shortx https://target.example/app/

# Only check whether a target is vulnerable (no enumeration)
shortx -d https://target.example/

# Authenticated scan with custom headers, cookie and TLS verification disabled
shortx https://target.example/ -k -H "Host: target.example" -b "SESSION=abc123"

# Add targets individually with -a, or load them from a file with -l
shortx -a https://target.example/ -a https://target.example/app/
shortx -l targets.txt --json -o results.ndjson

# Add your own candidate filenames (resolved full URLs are shown by default)
shortx https://target.example/ -w custom-names.txt

# Update ShortX itself to the latest GitHub release
shortx --update
```

## Sample output

```text
$ shortx -w extra.txt http://target.example/
███████╗██╗  ██╗ ██████╗ ██████╗ ████████╗██╗  ██╗
██╔════╝██║  ██║██╔═══██╗██╔══██╗╚══██╔══╝╚██╗██╔╝
███████╗███████║██║   ██║██████╔╝   ██║    ╚███╔╝
╚════██║██╔══██║██║   ██║██╔══██╗   ██║    ██╔██╗
███████║██║  ██║╚██████╔╝██║  ██║   ██║   ██╔╝ ██╗
╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝

ShortX v1.2.0 · IIS 8.3 short filename enumeration
by Abu Raihan Biswas (@zapstiko) · for authorized testing only

[*] Target   http://target.example/
    Server   BaseHTTP Python/3.15.3, Microsoft-IIS/10.0
[+] Vulnerable  method=OPTIONS suffix=/ tildes=~1 match=200 nomatch=404
  [FOUND] [FILE] /README?~1  ->  http://target.example/readmefile
  [FOUND] [DIR]  /ADMINI?~1/  ->  http://target.example/administrator/
  [FOUND] [FILE] /TEST~1.SOA?  ->  http://target.example/test.soap
  [FOUND] [FILE] /DEFAUL?~1.ASP?  ->  http://target.example/default.aspx
  [FOUND] [FILE] /REDIRE?~1.ASP?  ->  http://target.example/redirect.aspx
  [FOUND] [FILE] /IISSTA?~1.HTM?  ->  http://target.example/iisstart.html
  [FOUND] [FILE] /WEB~1.CON?  ->  http://target.example/web.config
  [FOUND] [FILE] /GLOBAL?~1.ASA?  ->  http://target.example/global.asax
  [FOUND] [FILE] /MOBILE?~1.ASP?  ->  http://target.example/mobile.aspx
[*] Scanning /administrator/ (method=OPTIONS, tildes=~1)
  [FOUND] [DIR]  /administrator/BACKUP?~1/  ->  http://target.example/administrator/backupfiles/
  [FOUND] [FILE] /administrator/SECRET?~1.CON?  ->  http://target.example/administrator/secret.config
[*] Scanning /administrator/backupfiles/ (method=OPTIONS, tildes=~1)
  [FOUND] [FILE] /administrator/backupfiles/DATABA?~1.BAK?  ->  http://target.example/administrator/backupfiles/database_backup.bak

[*] Finished in 0.12s · targets=1 vulnerable=1 findings=12 (files=10 dirs=2 resolved=12) requests=1541 retries=0 errors=0
```

The scan above ran against the bundled test fixture; `extra.txt` supplies the
fixture's candidate names that are not in the built-in wordlist (`test.soap`,
`secret.config`, `database_backup.bak`, `readmefile`, `redirect.aspx`,
`mobile.aspx`). Finding order can vary between runs because requests are
concurrent.

How to read the results:

- `[FOUND]` marks a confirmed finding whose full filename (and full URL) was
  successfully resolved. Only confirmed `[FOUND]` findings are shown in default
  mode. `FILE` / `DIR` is a best-effort classification (IIS redirects directory
  requests without a trailing slash, files are requested directly).
- A `?` in the displayed name marks uncertainty because the 8.3 limit was
  reached: in `DEFAUL?~1.ASP?` the real filename starts with `DEFAUL` and the
  real extension starts with `ASP` (for example `default.aspx`).
- `-> URL` is the resolved full URL, shown by default; it only appears after the
  candidate was confirmed to exist on the server. Use `--no-full-url` to print
  bare resolved names instead.
- `[CANDIDATE]` marks an unresolved or partially identified short name that
  could not be resolved to a full filename. Candidate lines appear only in
  verbose mode (`-v`).
- `-v` / `--verbose` prints all scanning activity: every HTTP request and
  response code (`[trace]`), detection baselines and tilde checks, discovered
  short-name candidates, and long-name resolution attempts (`[debug]`). JSON
  output remains unfiltered and includes all findings; `-v` adds `log` events.
- `[-] Not vulnerable ...` means the target is not IIS-related or not
  vulnerable; it is ignored (counted as `skipped` in the JSON summary).
- `[?] INCONCLUSIVE — ...` means the server did not provide a reliable response
  difference (for example it returns identical responses for every request, or
  repeated observations/controls disagreed). ShortX reports the detection
  limitation instead of guessing; the summary includes `inconclusive=N`.
- `[!] Target redirects to ... — scan that URL instead` is shown for redirects
  that cannot be followed automatically (for example to `/login`). Same-path
  redirects such as `http://` → `https://` are followed silently and the
  upgraded URL is scanned.

## How it works

Windows keeps an 8.3 alias for files and directories whose names do not fit the
old `8.3` limits (for example `web.config` becomes `WEB~1.CON` and
`default.aspx` becomes `DEFAUL~1.ASP`). IIS historically allowed wildcards in
URLs containing a tilde to be resolved against these aliases, which leaks
information about their existence.

ShortX follows a four-stage process:

1. **Detection / calibration.** For each directory, combinations of HTTP
   methods (`OPTIONS`, `HEAD`, `TRACE`, `DEBUG`, `GET`, `POST`, …) and path
   suffixes (`/`, empty, `/.aspx`, `?aspxerrorpath=/`, …) are probed with
   wildcard paths. The default quick list tries `OPTIONS`, `HEAD`, `TRACE`,
   `DEBUG`, `GET`, `POST`, `PUT`, `PATCH` and `DELETE`. `-p 1` uses the
   thorough list, which adds the full IANA method set (`CONNECT`, `PRI`,
   `ACL`, `PROPFIND`, `PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`,
   `SEARCH`, `REPORT`, `VERSION-CONTROL`, `CHECKOUT`, `CHECKIN`,
   `UNCHECKOUT`, `MERGE`, `LABEL`, `UPDATE`, `BIND`, `REBIND`, `UNBIND`,
   `LINK`, `UNLINK`, `ORDERPATCH`, `MKWORKSPACE`, `MKACTIVITY`, `MKCALENDAR`,
   `BASELINE-CONTROL`, `MKREDIRECTREF`, `UPDATEREDIRECTREF`, `QUERY`) plus
   IIS/legacy and commonly used methods (`TRACK`, `SOURCE`, `PURGE`, `PROXY`)
   and Microsoft Exchange/WebDAV methods (`BMOVE`, `BCOPY`, `BDELETE`,
   `BPROPFIND`, `BPROPPATCH`, `X-MS-ENUMATTS`, `RPC_IN_DATA`,
   `RPC_OUT_DATA`, `SUBSCRIBE`, `UNSUBSCRIBE`, `NOTIFY`, `POLL`,
   `M-SEARCH`). The wildcard probes are:
   - `/*7*/`, `/*9*/`, … — multiple (3) tilde-less wildcard baselines with
     random digits 5–9 establish the non-existent response fingerprint;
   - `/*~0*/` and `/*~9*/` (impossible tilde tails) are known non-existent
     filename controls and must be consistent with each other;
   - `/*~1*/` … `/*~4*/` are candidates: each must differ reliably from the
     baseline and impossible-tilde controls, from a random non-existent prefix
     control (`/<random6>*~N*/`), and across two repeated observations;
   - responses are compared by HTTP status, normalized length, relevant
     headers (`Content-Type`, `Location`, `Content-Disposition`,
     `X-AspNet-Version`, `X-Powered-By`, …), and a body fingerprint after
     dynamic content normalization (request path, timestamps, UUIDs, long
     hex/numeric IDs, CSRF tokens); token similarity handles remaining small
     dynamic differences;
   - verdicts: `CONFIRMED` (reliable difference), `REJECTED` (identical to a
     control / canonical redirect / patched behaviour), `INCONCLUSIVE`
     (identical responses for all requests, unstable repeated observations or
     controls that disagree). No candidate is ever confirmed without a
     reliable difference.

2. **Character set discovery.** With the working method and suffix, ShortX
   asks `/*<c>*~N*` and `/*~N*<c>*` for each candidate character to learn
   which characters occur in filename and extension positions. Only those are
   tried during enumeration. If the probes return nothing although the target
   tested vulnerable (for example behind a WAF or rate limiting), ShortX falls
   back to the full configured character set so enumeration still runs.

3. **Enumeration.** For each tilde and character, the filename is grown one
   character at a time using these probes (shown with the suffix `/`; the
   calibrated suffix is substituted when a different one works better):
   - `/<prefix>*~N*/` — does any short name start with this prefix?
   - `/<prefix>~N*/` — is the filename part complete?
   - `/<prefix>~N/` — does the exact short name exist?
   - `/<prefix>%3f*~N*/` — are there more characters before the tilde?
     (`%3f` is an encoded `?`, matching exactly one character.)

   Extensions are enumerated the same way starting from `.` up to three
   characters. Completed names are classified and, when a directory, queued for
   recursive scanning.

4. **Long-name resolution.** For each finding, the wordlist index yields
   candidates whose Windows 8.3 name matches the discovered short name (same
   filename prefix and extension prefix). For findings with an extension,
   filename stems from the wordlist are also combined with every built-in IIS
   extension whose 8.3 short form matches the discovered extension part
   (extension mixing, e.g. `TEST~1.SOA` + stem `test` → `test.soap`). Each
   candidate is verified on the server:
   - `method` mode sends the unregistered `_` HTTP method; IIS answers
     `405 Method Not Allowed` for existing paths and `404` otherwise. Responses
     are compared against `_` requests for random non-existent paths with the
     same extension, and confirmed candidates are re-checked.
   - `status` mode compares the full response fingerprint (status, length,
     headers, normalized body) against random non-existent paths that use the
     same extension as the candidate (for example `.aspx` or `.config`).
   - `auto` picks `method` only when `_` returns `405` and a known non-existent
     control does not return `405`; otherwise it uses `status`. If the
     preferred oracle cannot confirm any candidate, it falls back to the other
     one. The mode may be omitted (`--autocomplete` / `-r` alone means `auto`).

### Why short names are only partially visible

The 8.3 filename part is truncated to 6 characters followed by `~N`
(`N` = 1..4), and the extension to 3 characters. Everything beyond that is
lost, so enumeration can only recover `DEFAUL~1.ASP`, not `default.aspx`.
Names that already fit in 8.3 format (for example `robots.txt` or
`favicon.ico`) have **no** tilde alias and cannot be discovered this way.

## Usage

```text
shortx [flags] <url|@file>...
shortx --help
shortx --version
```

- Targets may be full URLs or host names (`https://` is assumed when no scheme
  is given). A trailing slash is added when missing, and query strings and
  fragments are dropped.
- Targets can be passed as positional arguments, with `-u/--url` or
  `-a/--add-url` (repeatable), or loaded from files with `-l/--list FILE`
  (repeatable) or by prefixing a positional argument with `@`. Target files
  contain one target per line; blank lines and `#` comments are ignored.
- Use `-d` / `--detect-only` to stop after vulnerability detection without
  enumerating short names.
- Use `-U` / `--update` to self-update the installed binary from GitHub
  releases (see [Updating](#updating)).
- `shortx help` and `shortx version` are accepted as convenience aliases for
  `--help` and `--version`.

### Target and HTTP flags

| Flag | Description |
| --- | --- |
| `-u, --url URL` | Target URL (repeatable; positional arguments also accepted) |
| `-a, --add-url URL` | Add a target URL (repeatable; alias for `--url`) |
| `-l, --list FILE` | Read target URLs from `FILE`, one per line, `#` comments and blank lines ignored (repeatable) |
| `-H, --header "Name: Value"` | Extra request header, e.g. `Host: example.com` (repeatable) |
| `-b, --cookie STRING` | Raw `Cookie` header value |
| `-A, --user-agent STRING` | `User-Agent` header (default: recent desktop Chrome UA) |
| `--auth USER:PASS` | HTTP Basic authentication credentials |
| `-x, --proxy URL` | Proxy URL (`http`, `https` or `socks5`; `socks5h` is accepted as an alias and DNS is resolved through the proxy); a missing scheme defaults to `http://`, so `--proxy 127.0.0.1:8080` works. With Burp Suite, its interception CA is fetched and trusted automatically from `http://burp/cert`, so HTTPS targets work without `-k` |
| `--tor` | Route all requests through Tor's SOCKS5 proxy at `127.0.0.1:9050` (`socks5`, DNS resolved through Tor). Also applies to `--update` |
| `--tor-proxy ADDR` | Tor SOCKS5 proxy address (default `127.0.0.1:9050`; Tor Browser uses `127.0.0.1:9150`). Implies `--tor`; cannot be combined with `--proxy` |
| `-k, --insecure` | Do not verify TLS certificates |
| `-t, --timeout SECONDS` | Per-request timeout (default `10`) |
| `--retries N` | Retries for transport-level failures (default `2`) |
| `-c, --concurrency N` | Maximum concurrent HTTP requests (default `20`) |

### Detection and enumeration flags

| Flag | Description |
| --- | --- |
| `-d, --detect-only` | Stop after vulnerability detection (no enumeration) |
| `-p, --patience LEVEL` | `0` = quick probe list, `1` = thorough (all IANA/IIS/WebDAV/Exchange methods and more suffixes) |
| `--method METHOD` | Force the HTTP method used for wildcard probes |
| `--suffix SUFFIX` | Force the suffix appended to wildcard probes (`--suffix=` forces an empty suffix) |
| `--chars CHARS` | Filename characters to enumerate (default `ETAOINSHRDLUCMFWYPVBGKJQXZ0123456789-_$!~#'&()@^{}`) |
| `--ext-chars CHARS` | Extension characters to enumerate (default: the built-in default set) |
| `-n, --no-recurse` | Do not scan discovered directories |
| `--depth N` | Maximum recursion depth (default `4`; `0` = root only) |

Character sets are upper-cased, de-duplicated and stripped of characters that
cannot occur in an 8.3 name part (`. * ? / \ : < > | "` and whitespace). The
`%` character is excluded from the default set because IIS has a quirk where
characters following a percent sign can produce false positives; add it with
`--chars` if you really need it.

### Long-name resolution flags

| Flag | Description |
| --- | --- |
| `-r, --autocomplete [MODE]` | `auto`, `method`, `status` or `none` (default `auto`). The mode may be omitted for `auto`, e.g. `shortx --autocomplete https://target.example/` |
| `-w, --wordlist FILE` | Extra candidate long names, one per line (repeatable) |
| `--no-builtin-wordlist` | Disable the embedded wordlist and IIS extension list |

### Output flags

| Flag | Description |
| --- | --- |
| `--format FORMAT` | `human` or `json` (NDJSON events) (default `human`) |
| `--json` | Shorthand for `--format json` |
| `-o, --output FILE` | Also write results to `FILE` (same format, no ANSI colors) |
| `--no-color` | Disable ANSI colors (also honors `NO_COLOR` and non-TTY output) |
| `--no-full-url` | Print bare resolved names instead of full URLs (full URLs are the default) |
| `-q, --quiet` | Only print confirmed `[FOUND]` findings |
| `-v, --verbose` | Show all scanning activity: HTTP requests and response codes, tilde checks, discovered short-name candidates and long-name resolution attempts (`-vv` is accepted as the same full activity level) |

### Update and miscellaneous flags

| Flag | Description |
| --- | --- |
| `-U, --update` | Update the installed binary to the latest GitHub release and exit |
| `-V, --version` | Print version and exit |
| `-h, --help` | Show help and exit |

Short boolean flags can be grouped (`-kn`, `-qF`). Values can be attached to
short flags (`-c50`, `-wlist.txt`) or separated with `=` for long flags
(`--timeout=30`).

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success: the scan completed (vulnerable or not), or `--update` succeeded / was already up to date |
| `1` | Runtime failure: no target was reachable, the update failed, or the output file could not be written |
| `2` | Usage or configuration error (unknown flags, invalid values, missing targets, removed subcommands) |
| `130` | Interrupted (Ctrl-C) — partial results and summary are still printed |

## Wordlists and long-name resolution

The embedded wordlist (`internal/scanner/wordlist.txt`) has two sections:

- a curated list of common IIS / ASP.NET files, directories, backups and admin
  paths (`web.config`, `global.asax`, `default.aspx`, `iisstart.html`,
  `appsettings.json`, `aspnet_client`, `administrator`, …; 330+ usable
  candidates), placed first so those candidates are tried first;
- an extended list of common IIS paths and filenames (73k lines → about 24,000
  usable candidates in total after normalization and 8.3 filtering).

Candidates that already fit in 8.3 format are skipped automatically because
Windows never generates tilde aliases for them, and entries are de-duplicated
case-insensitively.

### Extension mixing

ShortX also embeds a list of 660+ IIS / web file extensions
(`internal/scanner/extensions.txt`: ASP.NET/IIS handlers and project files such
as `aspx`, `ashx`, `asmx`, `asax`, `ascx`, `axd`, `svc`, `cshtml`, `razor`,
`xamlx`, `config`, `csproj`, `dll`, classic IIS extensions such as `asa`,
`htr`, `idc`, `idq`, `shtm`, web/source/config/data/log/key/archive/media
extensions such as `soap`, `bak`, `html`, `php`, `zip`, `json`, `sql`, `pem`,
`xlsx`, `mp4`, …). For
findings that include an extension part, filename stems from the wordlists are
combined with every extension whose 8.3 short form matches the discovered
extension (for example `TEST~1.SOA` with stem `test` → `test.soap`,
`REDIRE~1.ASP` with stem `redirect` → `redirect.aspx`), and each candidate is
verified on the server. This resolves files whose exact long filename is not in
the wordlist. Stems still come from the wordlists, so `--no-builtin-wordlist`
without `-w` disables mixing as well.

A custom wordlist is a plain text file with one candidate filename or directory
name per line, for example:

```text
# comments and blank lines are ignored
config.production.json
customer-uploads
backup_database_2024.sql
```

Paths are reduced to their last element (trailing slashes are ignored), query
strings and trailing dots are stripped, and names with invalid Windows
characters or non-ASCII characters are ignored. Custom entries are appended
after the built-in wordlist; use `--no-builtin-wordlist` to rely only on your
list (this also disables extension mixing), or `-r none` to skip resolution
entirely.

Resolution caveats:

- Windows checksum-style aliases (one or two leading filename characters plus
  four hex digits, such as `A5FAB~1.HTM`) are generated when more than four
  names in a directory collide on the same short prefix. They can be
  enumerated like any other short name, but ShortX does not predict them, so
  they will not be resolved.
- When several candidates share the same 8.3 name (for example `default.aspx`
  and `default2.aspx` both shorten to `DEFAUL~N.ASP`), candidates are tested
  in wordlist order and the first existing one wins. Put the most likely names
  first in your own wordlist.
- `method` mode relies on IIS returning `405` for existing paths with an
  unregistered method. In auto mode a known non-existent `_` control is checked
  first; if it also returns `405`, the oracle is rejected and status/fingerprint
  comparison is used instead. Forced `method` mode still requires candidate
  responses to differ from non-existent `_` controls.

## Response differential analysis

ShortX never trusts status codes or response length alone. For every response
it builds a normalized fingerprint (`internal/scanner/diff.go`):

- **HTTP status** and **normalized response length** (raw length is kept for
  diagnostics / declared `Content-Length`);
- **Relevant headers**: `Content-Type`, `Content-Disposition`, `Location`,
  `Content-Encoding`, `Content-Range`, `Content-Language`, `Allow`,
  `Accept-Ranges`, `Cache-Control`, `WWW-Authenticate`, `X-AspNet-Version`,
  `X-AspNetMvc-Version`, `X-Powered-By` (volatile headers such as `Date`,
  `Set-Cookie` and `ETag` are ignored);
- **Body fingerprint**: FNV-1a hash of the dynamically normalized body, with
  token-set similarity as a fallback for small dynamic differences.

Dynamic normalization replaces the request URL/path (so reflected paths do not
look different), CSRF/anti-forgery tokens, UUIDs, ISO/HTTP timestamps, clock
times, long hex IDs and long numeric IDs before hashing.

Known non-existent controls drive the verdicts:

- 3 random tilde-less wildcard baselines (`*5*`–`*9*`) for calibration;
- impossible-tilde controls `*~0*` and `*~9*`;
- a random 6-character non-existent prefix control per tilde
  (`/<random6>*~N*/`);
- per-extension random non-existent paths for long-name resolution (`_`
  method and `GET`).

A candidate is **CONFIRMED** only when it differs reliably from every relevant
control and repeated observations agree. It is **REJECTED** when it matches a
non-existent control (for example a uniform tilde response, a patched server or
a canonical redirect). It is **INCONCLUSIVE** when responses are identical for
all requests, repeated observations differ, or controls disagree. Identical
servers are reported as `INCONCLUSIVE` with an explicit detection limitation
rather than as vulnerable, and no findings are generated. Use `-v` to see the
per-candidate diagnostics (`CONFIRMED`, `REJECTED`, `INCONCLUSIVE`) with the
status, length, body fingerprint and relevant-header comparison reasons.

## JSON output

`--format json` (or `--json`) emits one JSON object per line (NDJSON). Event
types are distinguished by the `type` field. Example events (trimmed to one
finding; the summary reflects the sample scan above):

```json
{"type":"target","url":"http://target.example/","server":"BaseHTTP Python/3.15.3, Microsoft-IIS/10.0","probe_status":404,"reachable":true}
{"type":"detection","target":"http://target.example/","url":"http://target.example/","dir":"/","vulnerable":true,"classification":"CONFIRMED","reason":"candidate responses reliably differed from non-existent controls","method":"OPTIONS","suffix":"/","tildes":["~1"],"status_pos":200,"status_neg":404,"file_chars":{"~1":"ETAOINSRDLUMFWBG"},"ext_chars":{"~1":"TAONSHCMP"}}
{"type":"finding","target":"http://target.example/","url":"http://target.example/WEB~1.CON","dir":"/","name":"WEB~1.CON","pattern":"WEB~1.CON?","kind":"file","partial":true,"tilde":"~1","file_part":"WEB","ext_part":".CON","resolved":true,"fullname":"web.config","full_url":"http://target.example/web.config","classification":"CONFIRMED"}
{"type":"summary","targets":1,"reachable":1,"vulnerable":1,"skipped":0,"findings":12,"files":10,"dirs":2,"resolved":12,"requests":1541,"retries":0,"errors":0,"duration_ms":118}
```

| Event `type` | Fields |
| --- | --- |
| `target` | `url`, `server`, `aspnet_version`, `powered_by`, `probe_status`, `reachable`, `redirect`, `redirect_followed`, `error` |
| `detection` | `target`, `url`, `dir`, `vulnerable`, `classification` (`CONFIRMED`/`INCONCLUSIVE`/`REJECTED`), `reason`, `method`, `suffix`, `tildes`, `status_pos`, `status_neg`, `file_chars`, `ext_chars`, `error` |
| `finding` | `target`, `url`, `dir`, `name`, `pattern`, `kind` (`file`/`dir`), `partial`, `tilde`, `file_part`, `ext_part`, `resolved`, `fullname`, `full_url`, `classification` |
| `log` | `level`, `message` (only with `-v` / `-vv`; includes CONFIRMED/REJECTED/INCONCLUSIVE diagnostics) |
| `summary` | `targets`, `reachable`, `vulnerable`, `skipped`, `inconclusive` (when > 0), `findings`, `files`, `dirs`, `resolved`, `requests`, `retries`, `errors`, `duration_ms` |

`probe_status` is the HTTP status of the initial fingerprint request (the
target URL with `.aspx` appended, e.g. `http://target.example/.aspx`), not a
scan result. Optional fields with empty values are omitted. JSON output is not
filtered by default mode: every finding (including unresolved candidates) is
emitted, and `-v` adds `log` events.

## Tips and troubleshooting

- **"Not vulnerable" on a real IIS box?** Try `-p 1` (thorough methods and
  suffixes), force a method/suffix (`--method OPTIONS --suffix /`) or retry —
  some servers intermittently diverge on wildcard responses.
- **HTTP to HTTPS redirects:** same-path redirects (for example `http://` →
  `https://`) are followed automatically on the fingerprint probe and the
  upgraded URL is scanned. Redirects to other pages (for example `/login`) are
  reported with `[!] ... scan that URL instead`. Plain redirects are never
  treated as 8.3 matches during detection, which avoids false "Vulnerable"
  results on HTTP-only front ends.
- **WAF or rate limiting:** lower concurrency (`-c 5`), keep retries enabled,
  and consider `--patience 1`. Unstable responses are automatically skipped
  during calibration, but an aggressive WAF can still hide results.
- **IP blocks / anonymity with Tor:** `--tor` sends all traffic (including
  `--update`) through Tor's SOCKS5 proxy at `127.0.0.1:9050`; use
  `--tor-proxy 127.0.0.1:9150` for Tor Browser. DNS is resolved through the
  proxy (`socks5`). If the proxy is unreachable the error includes a hint, and
  connection-refused errors are not retried.
- **HTTPS through an intercepting proxy:** when `--proxy` points at Burp
  Suite, ShortX trusts Burp's CA automatically (fetched from `http://burp/cert`
  through the proxy), so HTTPS targets work without `-k` — also for `--update`.
  For other interception proxies pass `-k` or trust their CA. Burp's
  certificate for a bare IP target may lack an IP SAN: use the hostname or
  `-k`. Certificate verification errors are not retried.
- **Protected sites:** pass `--auth user:pass`, `-b "cookie=..."` or headers
  with `-H`. Enumeration and directory recursion work through the same
  credentials.
- **Detection is inconclusive for a single directory?** ShortX falls back to
  the parent directory's working probe before running the full detection
  matrix, so subdirectories are usually fast.
- **Servers that are not IIS** (Kestrel, nginx, Apache) do not exhibit this
  behaviour; the tool will simply report them as not vulnerable. The `[!] not
  IIS?` hint on the `Server` line is only a heuristic.

## Mitigation

Microsoft does not patch this behaviour; the supported fix is to disable
8.3 name creation on the server. Existing files keep their aliases until they
are renamed or stripped.

```powershell
# Disable 8.3 name creation globally (administrator shell)
fsutil 8dot3name set 1
# Equivalent registry value:
# HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\NtfsDisable8dot3NameCreation = 1
```

Disable the setting **before** deploying the web root, or strip existing short
names from the content directory with `fsutil 8dot3name strip` (review
compatibility with legacy applications first).

## Development

```bash
make build      # build ./shortx with version metadata
make install    # go install . with version metadata
make test       # go test ./...
make race       # go test -race ./...
make vet        # go vet ./...
make fmt        # gofmt -w .
make check      # vet + test
make clean      # remove ./shortx and dist/
```

Project layout:

```text
main.go                     entry point
internal/cli/               argument parsing, help text, human/JSON reporters
internal/scanner/           detection, enumeration, classification, autocomplete
internal/scanner/wordlist.txt  embedded built-in wordlist (curated + extended)
internal/scanner/extensions.txt  built-in IIS extension list for name mixing
internal/updater/           self-update from GitHub releases (checksum verified)
internal/iismock/           emulated IIS server used by tests
internal/version/           version string (overridable via -ldflags)
```

The test suite includes end-to-end scans against the emulated IIS server in
`internal/iismock`: vulnerability detection, character-set discovery,
enumeration (including `?` uncertainty markers), directory recursion, depth
limits, patched servers, forced methods and suffixes, detect-only mode,
unreachable targets, `auto` (including oracle fallback)/`method`/`status`/`none`
resolution modes, extension mixing (wordlist stems × built-in IIS extensions),
skipped non-vulnerable targets, thorough IIS/WebDAV method detection,
response differential analysis (dynamic normalization, body/header/length/
status comparison, repeated validation, INCONCLUSIVE identical-response
limitation, REJECTED generic-tilde/soft-404 handling, unreliable method oracle
rejection), resolved-only default output with `[FOUND]`, verbose activity
logging (`-v`), Tor/SOCKS5 routing, HTTP→HTTPS redirect
following and canonical-redirect rejection, character-set fallback, directory
summaries, JSON/quiet/output-file behavior and CLI error handling.
The updater has its own tests with a fake GitHub release server covering
checksum verification, platform asset selection, Windows `.exe` archives,
symlinked installs, unwritable directories, rate-limit errors and rollback-safe
binary replacement.

## Credits and references

- Original IIS tilde / 8.3 short name research by **Soroush Dalili**
  ([@irsdl](https://github.com/irsdl/IIS-ShortName-Scanner)):
  [Thirteen Years On: Advancing the Understanding of IIS Short File Name (SFN) Disclosure](https://soroush.me/blog/thirteen-years-on-advancing-the-understanding-of-iis-short-file-name-sfn-disclosure)
  and the original paper *Microsoft IIS tilde character vulnerability*.
- **bitquark**'s [shortscan](https://github.com/bitquark/shortscan) popularized
  the detection calibration, wordlist-based long name recovery and the `_`
  method existence check; it is a great reference implementation.
- Thomas Galvin's research on the 8.3 short filename checksum algorithm.

ShortX is an independent implementation written from scratch in Go; it is not
affiliated with the projects above.

## License

[MIT](LICENSE) © zapstiko
