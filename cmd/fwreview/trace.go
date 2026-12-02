package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/project"
)

// runTrace implements `fwreview trace`: follow one flow through the sites
// given with -s, printing every policy evaluated at every hop.
// Exit codes: 0 reachable, 3 denied / no route / incomplete, 1 error, 2 usage.
func runTrace(args []string) int {
	var siteGroups [][]string
	var configArgs []string
	counters, vendor := "", "auto"
	q := fwanalysis.TraceQuery{Proto: "tcp", Port: -2}
	asJSON, all := false, false

	fail := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
		return 2
	}
	for i := 0; i < len(args); {
		a := args[i]
		// "--flag=value" is split once so every flag below handles one shape
		val := ""
		hasVal := false
		if strings.HasPrefix(a, "--") {
			if k, v, ok := strings.Cut(a, "="); ok {
				a, val, hasVal = k, v, true
			}
		}
		take := func() (string, bool) {
			if hasVal {
				i++
				return val, true
			}
			i++
			if i >= len(args) {
				return "", false
			}
			v := args[i]
			i++
			return v, true
		}
		takeList := func() []string {
			if hasVal {
				i++
				return []string{val}
			}
			i++
			var vals []string
			for i < len(args) && !strings.HasPrefix(args[i], "-") {
				vals = append(vals, args[i])
				i++
			}
			return vals
		}
		str := func(dst *string) bool {
			v, ok := take()
			*dst = v
			return ok
		}
		var ok = true
		switch a {
		case "-s", "--site":
			g := takeList()
			ok = len(g) > 0
			siteGroups = append(siteGroups, g)
		case "-c", "--config":
			g := takeList()
			ok = len(g) > 0
			configArgs = append(configArgs, g...)
		case "-j", "--counters":
			ok = str(&counters)
		case "-v", "--vendor":
			ok = str(&vendor)
		case "--from":
			ok = str(&q.FromSite)
		case "--src":
			ok = str(&q.Src)
		case "--dst":
			ok = str(&q.Dst)
		case "--proto":
			ok = str(&q.Proto)
		case "--src-zone":
			ok = str(&q.SrcZone)
		case "--dst-zone":
			ok = str(&q.DstZone)
		case "--port":
			var p string
			if ok = str(&p); ok {
				n, err := strconv.Atoi(p)
				if err != nil {
					return fail("--port needs a number")
				}
				q.Port = n
			}
		case "--json":
			asJSON = true
			i++
		case "--all":
			all = true
			i++
		case "-h", "--help":
			usage()
			return 0
		default:
			return fail("unknown argument %q", args[i])
		}
		if !ok {
			return fail("%s needs a value", a)
		}
	}
	if q.Src == "" || q.Dst == "" {
		return fail("--src and --dst are required")
	}
	if q.Port == -2 { // not given: icmp means any type, others are an error
		if strings.EqualFold(q.Proto, "icmp") {
			q.Port = -1
		} else {
			return fail("--port is required for %s", q.Proto)
		}
	}

	specs, err := project.BuildSpecs(siteGroups, configArgs, counters)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if len(specs) == 0 {
		return fail("give at least one site: -s NAME FILE...")
	}
	_, sites, err := project.BuildProject(specs, vendor)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if q.FromSite == "" {
		q.FromSite = sites[0].ID
	}
	res, err := fwanalysis.Trace(sites, q)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if asJSON {
		data, _ := json.MarshalIndent(res, "", " ")
		os.Stdout.Write(data)
		fmt.Println()
	} else {
		printTrace(res, q, all)
	}
	if res.Verdict != fwanalysis.VerdictReachable {
		return 3
	}
	return 0
}

func printTrace(res *fwanalysis.TraceResult, q fwanalysis.TraceQuery, all bool) {
	fmt.Printf("%s %s → %s", strings.ToUpper(q.Proto), q.Src, q.Dst)
	if q.Port >= 0 {
		fmt.Printf(":%d", q.Port)
	}
	fmt.Println()
	for n, h := range res.Hops {
		fmt.Printf("\n[%d] %s: %s → %s", n+1, h.Site, h.Ingress, h.Egress)
		if h.Tunnel != "" {
			fmt.Printf("  (tunnel %s)", h.Tunnel)
		}
		fmt.Println()
		for _, p := range h.Policies {
			if !all && p.Status == fwanalysis.TraceSkipped {
				continue
			}
			mark := map[string]string{"decisive": "▶", "shadowed": "·", "maybe": "?", "passthrough": "~", "skipped": " "}[p.Status]
			name := p.Name
			if p.ID != "" {
				name = "#" + p.ID + " " + name
			}
			line := fmt.Sprintf("  %s %-6s %-40s %s", mark, strings.ToUpper(p.Action), name, p.Status)
			if p.ShadowedBy != "" {
				line += " by #" + p.ShadowedBy
				if p.Opposite {
					line += " (opposite action!)"
				}
			}
			fmt.Println(line)
			if p.Reason != "" && (p.Status != fwanalysis.TraceDecisive || p.Implicit) {
				fmt.Println("      " + p.Reason)
			}
		}
		for _, n := range h.Notes {
			fmt.Println("  note:", n)
		}
		if h.Stop != "" {
			fmt.Println("  stop:", h.Stop)
		}
	}
	fmt.Printf("\n== %s: %s ==\n", strings.ToUpper(res.Verdict), res.Summary)
	for _, n := range res.Notes {
		fmt.Println("note:", n)
	}
}
