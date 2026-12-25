// Command rampart is the Go rewrite of app.py: a firewall config review
// server with upload, plus a `parse` CLI subcommand that mirrors the old
// `python3 app.py` CLI (used for sanity checks and golden tests).
//
//	rampart parse [-s Name files...] [-c files...] [-j counters.json]
//	               [-v auto|<vendor>] [-o out.json | --build-only]
//	rampart audit [-s Name files...] [-c files...] [-j counters.json]
//	               [-v auto|<vendor>] [-rules FILE] [--json|--csv|--pdf] [-o FILE]
//	               [--fail-on critical|high|medium|low|info]
//	rampart diff OLD NEW [-n NAME] [-v auto|<vendor>] [-rules FILE]
//	               [--peer NAME FILE...] [--json|--csv|--pdf] [-o FILE]
//	rampart trace -s Name files... [-s Name files...] --src IP --dst IP --proto tcp --port N
//	               [--from SITE] [--src-zone Z] [--dst-zone Z] [--all] [--json]
//	rampart serve [-addr 127.0.0.1:8000] [-data data/]
//	rampart init-admin -name admin   (phase 3)
//	rampart list-users | reset-password | set-system-admin   (recovery, see users.go)
//	rampart backup | restore   (see backup.go)
//	rampart load-demo | remove-demo   (synthetic demo tenant, see demo.go)
package main

import (
	"fmt"
	"os"
	"strings"

	"rampart/internal/vendors"
)

// version is stamped at build time: -ldflags "-X main.version=1.2.3".
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "parse":
		code = runParse(os.Args[2:])
	case "audit":
		code = runAudit(os.Args[2:])
	case "diff":
		code = runDiff(os.Args[2:])
	case "trace":
		code = runTrace(os.Args[2:])
	case "serve":
		code = runServe(os.Args[2:])
	case "init-admin":
		code = runInitAdmin(os.Args[2:])
	case "list-users":
		code = runListUsers(os.Args[2:])
	case "reset-password":
		code = runResetPassword(os.Args[2:])
	case "set-system-admin":
		code = runSetSystemAdmin(os.Args[2:])
	case "load-demo":
		code = runLoadDemo(os.Args[2:])
	case "remove-demo":
		code = runRemoveDemo(os.Args[2:])
	case "backup":
		code = runBackup(os.Args[2:])
	case "restore":
		code = runRestore(os.Args[2:])
	case "version":
		fmt.Println("rampart", version)
	case "healthcheck":
		code = runHealthcheck(os.Args[2:])
	default:
		usage()
		code = 2
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintf(os.Stderr, `rampart — firewall config review server

Usage:
  rampart parse [flags]   parse export files, print the data.json payload
  rampart audit [flags]   run the YAML-configured config audit over export files
  rampart diff OLD NEW    compare two versions of one config (policies, objects, VPN, findings, paths)
  rampart trace [flags]   follow one flow (src, dst, proto, port) through the sites
  rampart serve [flags]   run the HTTP server (phase 3)
  rampart init-admin      create the first admin user (phase 3)
  rampart list-users      list accounts, flags and tenant memberships   [-data DIR]
  rampart reset-password  recovery: set a new password (FW_NEW_PASSWORD) [-name NAME -data DIR]
  rampart set-system-admin  recovery: grant/revoke the system admin role [-name NAME [-off] -data DIR]
  rampart load-demo       create the "Demo" tenant with synthetic firewalls of every vendor   [-data DIR]
  rampart remove-demo     delete the "Demo" tenant again   [-force -data DIR]
  rampart backup          write a backup archive (database + uploads)   [-dir DIR -data DIR; DIR defaults to FW_BACKUP_DIR]
  rampart restore         restore an archive into the data directory (server stopped)   [-force -data DIR] ARCHIVE
  rampart version         print the build version
  rampart healthcheck     probe a running server (exit 0 = healthy; for container healthchecks)

parse flags:
  -s, --site NAME_OR_FILE...   one site: optional name followed by its files (repeatable)
  -c, --config FILE...         single site: config export files
  -j, --counters FILE          counters JSON export (optional)
  -v, --vendor auto|<vendor>           force vendor (default: auto-detect per site);
                                       known vendors: %s
  -o, --out FILE               output path (default: stdout)
      --build-only             write web/static/data.json (legacy CLI behaviour)

audit flags: same as parse, plus:
  -rules, --rules FILE         audit rules YAML (default: embedded rules only)
      --json | --csv | --pdf   export the findings (pdf needs -o)
  -o, --output FILE            write the export to FILE (default: stdout)
      --severity S             export only this severity
      --category C             export only this category
      --family ipv4|ipv6       export only findings on IPv4 / IPv6 (or dual-stack) policies
      --search TEXT            export only findings containing TEXT
      --fail-on SEVERITY       exit 3 if a finding of that severity or worse exists

diff flags: rampart diff OLD NEW, plus:
  -n, --name NAME              site name used on both sides (default: site)
  -v, --vendor auto|<vendor>   force vendor (default: auto-detect)
  -rules, --rules FILE         audit rules YAML (default: embedded rules only)
      --peer NAME FILE...      a peer site added to both sides, so end-to-end paths and
                               tunnel links with the compared site are compared too (repeatable)
      --json | --csv | --pdf   export the comparison (pdf needs -o)
  -o, --output FILE            write the export to FILE (default: stdout)
  exit 0 = no differences, 3 = the versions differ

trace flags: -s/-c/-j/-v as for parse, plus:
      --src IP --dst IP        the flow (IPv4 or IPv6, same family)
      --proto tcp|udp|sctp|icmp  (default tcp)
      --port N                 destination port (icmp: type, default any)
      --from SITE              start site (default: the first -s)
      --src-zone Z             source zone when the source IP is in no known subnet
      --dst-zone Z             destination zone when no zone or tunnel owns the destination
      --all                    also list policies that do not match
      --json                   machine-readable output
  exit 0 = reachable, 3 = denied / no route / incomplete
`, strings.Join(vendors.Names(), ", "))
}
