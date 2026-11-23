// Command fwreview is the Go rewrite of app.py: a firewall config review
// server with upload, plus a `parse` CLI subcommand that mirrors the old
// `python3 app.py` CLI (used for sanity checks and golden tests).
//
//	fwreview parse [-s Name files...] [-c files...] [-j counters.json]
//	               [-v auto|fortigate|mikrotik] [-o out.json | --build-only]
//	fwreview serve [-addr 127.0.0.1:8000] [-data data/]
//	fwreview init-admin -name admin   (phase 3)
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "parse":
		code = runParse(os.Args[2:])
	case "serve":
		code = runServe(os.Args[2:])
	case "init-admin":
		code = runInitAdmin(os.Args[2:])
	default:
		usage()
		code = 2
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprint(os.Stderr, `fwreview — firewall config review server (Go rewrite)

Usage:
  fwreview parse [flags]   parse export files, print the data.json payload
  fwreview serve [flags]   run the HTTP server (phase 3)
  fwreview init-admin      create the first admin user (phase 3)

parse flags:
  -s, --site NAME_OR_FILE...   one site: optional name followed by its files (repeatable)
  -c, --config FILE...         single site: config export files
  -j, --counters FILE          counters JSON export (optional)
  -v, --vendor auto|fortigate|mikrotik   force vendor (default: auto-detect per site)
  -o, --out FILE               output path (default: stdout)
      --build-only             write web/static/data.json (legacy CLI behaviour)
`)
}
