package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"fwreview/internal/project"
)

// runParse implements the `parse` subcommand with argparse-style
// nargs="+" handling (Go's flag package stops at the first positional,
// so we parse manually): flags may be interspersed with their values.
func runParse(args []string) int {
	var siteGroups [][]string
	var configArgs []string
	counters, vendor, out := "", "auto", "-"
	buildOnly := false

	takeValues := func(i *int, name string) []string {
		// after "-s"/"--site"/"-c"...: consume until next flag
		*i++
		var vals []string
		for *i < len(args) && !strings.HasPrefix(args[*i], "-") {
			vals = append(vals, args[*i])
			*i++
		}
		if len(vals) == 0 {
			fmt.Fprintf(os.Stderr, "error: %s needs at least one value\n", name)
			os.Exit(2)
		}
		return vals
	}
	takeOne := func(i *int, name string) string {
		*i++
		if *i >= len(args) {
			fmt.Fprintf(os.Stderr, "error: %s needs a value\n", name)
			os.Exit(2)
		}
		v := args[*i]
		*i++
		return v
	}

	for i := 0; i < len(args); {
		a := args[i]
		switch {
		case a == "-s" || a == "--site":
			siteGroups = append(siteGroups, takeValues(&i, a))
		case strings.HasPrefix(a, "-s=") || strings.HasPrefix(a, "--site="):
			v := strings.SplitN(a, "=", 2)[1]
			siteGroups = append(siteGroups, []string{v})
			i++
		case a == "-c" || a == "--config":
			configArgs = append(configArgs, takeValues(&i, a)...)
		case strings.HasPrefix(a, "-c=") || strings.HasPrefix(a, "--config="):
			configArgs = append(configArgs, strings.SplitN(a, "=", 2)[1])
			i++
		case a == "-j" || a == "--counters":
			counters = takeOne(&i, a)
		case strings.HasPrefix(a, "-j=") || strings.HasPrefix(a, "--counters="):
			counters = strings.SplitN(a, "=", 2)[1]
			i++
		case a == "-v" || a == "--vendor":
			vendor = takeOne(&i, a)
		case strings.HasPrefix(a, "-v=") || strings.HasPrefix(a, "--vendor="):
			vendor = strings.SplitN(a, "=", 2)[1]
			i++
		case a == "-o" || a == "--out":
			out = takeOne(&i, a)
		case strings.HasPrefix(a, "-o=") || strings.HasPrefix(a, "--out="):
			out = strings.SplitN(a, "=", 2)[1]
			i++
		case a == "--build-only":
			buildOnly = true
			i++
		case a == "-h" || a == "--help":
			usage()
			return 0
		default:
			fmt.Fprintf(os.Stderr, "error: unknown argument %q\n", a)
			usage()
			return 2
		}
	}

	specs, err := project.BuildSpecs(siteGroups, configArgs, counters)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	top, _, err := project.BuildProject(specs, vendor)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	path := out
	if buildOnly {
		path = "web/static/data.json"
	}
	data, err := json.MarshalIndent(top, "", " ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if path == "-" {
		os.Stdout.Write(data)
		fmt.Println()
		return 0
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "[+] Written %s\n", path)
	return 0
}
