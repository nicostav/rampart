package main

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"rampart/internal/audit"
	"rampart/internal/auditexport"
	"rampart/internal/model"
	"rampart/internal/project"
)

// runAudit implements the `audit` subcommand: parse the given export files and
// run the YAML-configured audit rules over each site. Findings go to stdout
// (human table, or JSON with --json); --fail-on SEVERITY exits non-zero when
// a finding of that severity or worse exists (for CI).
//
//	rampart audit [-s Name files...] [-c files...] [-j counters.json]
//	               [-v auto|<vendor>] [-rules FILE] [--json|--csv|--pdf] [-o FILE]
//	               [--severity S] [--category C] [--family ipv4|ipv6] [--search TEXT]
//	               [--fail-on critical|high|medium|low|info]
func runAudit(args []string) int {
	var siteGroups [][]string
	var configArgs []string
	counters, vendor, rulesPath := "", "auto", ""
	format, outPath := "", ""
	var filter auditexport.Filter
	failOn := ""

	takeValues := func(i *int, name string) []string {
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
			siteGroups = append(siteGroups, []string{strings.SplitN(a, "=", 2)[1]})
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
		case a == "-rules" || a == "--rules":
			rulesPath = takeOne(&i, a)
		case strings.HasPrefix(a, "-rules=") || strings.HasPrefix(a, "--rules="):
			rulesPath = strings.SplitN(a, "=", 2)[1]
			i++
		case a == "--json" || a == "--csv" || a == "--pdf":
			format = a[2:]
			i++
		case a == "-o" || a == "--output" || a == "--out":
			outPath = takeOne(&i, a)
		case a == "--severity":
			filter.Severity = takeOne(&i, a)
		case a == "--category":
			filter.Category = takeOne(&i, a)
		case a == "--family":
			filter.Family = takeOne(&i, a)
		case a == "--search":
			filter.Search = takeOne(&i, a)
		case a == "--fail-on":
			failOn = takeOne(&i, a)
		case strings.HasPrefix(a, "--fail-on="):
			failOn = strings.SplitN(a, "=", 2)[1]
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
	top, sites, err := project.BuildProject(specs, vendor)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	rs, err := audit.Load(rulesPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	for _, w := range rs.Warnings {
		fmt.Fprintf(os.Stderr, "[!] rules: %s\n", w)
	}

	type siteResult struct {
		Site     string          `json:"site"`
		Vendor   string          `json:"vendor"`
		Findings []model.Finding `json:"findings"`
	}
	var results []siteResult
	worst := 99
	for i, sc := range sites {
		findings := audit.Run(&top.Sites[i], sc.Ctx, rs)
		results = append(results, siteResult{Site: sc.ID, Vendor: top.Sites[i].Meta.Vendor, Findings: findings})
		for _, f := range findings {
			if r := sevRankOf(f.Severity); r < worst {
				worst = r
			}
		}
	}

	if format != "" {
		rep := &auditexport.Report{
			Generated:     time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
			Version:       version,
			RulesVersion:  rs.Version,
			RulesWarnings: rs.Warnings,
			Filter:        filter,
		}
		for i, res := range results {
			rep.Sites = append(rep.Sites, auditexport.Site{
				Site: res.Site, Vendor: res.Vendor,
				ConfigDate: top.Sites[i].Meta.ConfigDate,
				Findings:   filter.Apply(res.Findings),
				Data:       &top.Sites[i],
			})
		}
		var buf bytes.Buffer
		if err := auditexport.Write(&buf, format, rep); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		if outPath == "" && format == "pdf" {
			fmt.Fprintln(os.Stderr, "error: --pdf needs -o FILE")
			return 2
		}
		if outPath != "" {
			if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				return 1
			}
		} else {
			os.Stdout.Write(buf.Bytes())
		}
	} else {
		for _, res := range results {
			fmt.Printf("== %s (%s): %d findings ==\n", res.Site, res.Vendor, len(res.Findings))
			for _, f := range res.Findings {
				ref := ""
				if f.Ref != "" {
					ref = "  [" + f.Ref + "]"
				}
				fmt.Printf("  %-8s %-8s %s — %s%s\n", strings.ToUpper(f.Severity), f.Category, f.Title, f.Text, ref)
			}
			if len(res.Findings) == 0 {
				fmt.Println("  (none)")
			}
		}
		counts := map[string]int{}
		total := 0
		for _, res := range results {
			for _, f := range res.Findings {
				counts[f.Severity]++
				total++
			}
		}
		fmt.Printf("== %d findings: %s ==\n", total, summaryCounts(counts))
	}

	if failOn != "" {
		rank, ok := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[failOn]
		if !ok {
			fmt.Fprintf(os.Stderr, "error: --fail-on must be critical|high|medium|low|info\n")
			return 2
		}
		if worst <= rank {
			return 3
		}
	}
	return 0
}

func sevRankOf(sev string) int {
	switch sev {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func summaryCounts(counts map[string]int) string {
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if counts[sev] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[sev], sev))
		}
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}
