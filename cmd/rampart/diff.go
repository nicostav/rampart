package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	"rampart/internal/audit"
	"rampart/internal/auditexport"
	"rampart/internal/diff"
	"rampart/internal/model"
	"rampart/internal/project"
)

// runDiff implements the `diff` subcommand: compare two versions of one
// firewall config on the normalized model (policies, objects, zones, VPN),
// the audit findings and, with peers, the end-to-end paths and tunnel links.
//
//	rampart diff OLD NEW [-n NAME] [-v auto|<vendor>] [-rules FILE]
//	             [--peer NAME FILE...] [--json|--csv|--pdf] [-o FILE]
//
// exit 0 = no differences, 3 = the versions differ, 1 = error, 2 = usage.
func runDiff(args []string) int {
	var files []string
	var peers [][]string
	name, vendor, rulesPath, format, outPath := "site", "auto", "", "", ""
	for i := 0; i < len(args); {
		a := args[i]
		next := func() (string, bool) {
			i++
			if i >= len(args) {
				fmt.Fprintf(os.Stderr, "error: %s needs a value\n", a)
				return "", false
			}
			v := args[i]
			i++
			return v, true
		}
		var ok bool
		switch {
		case a == "-n" || a == "--name":
			if name, ok = next(); !ok {
				return 2
			}
		case a == "-v" || a == "--vendor":
			if vendor, ok = next(); !ok {
				return 2
			}
		case a == "-rules" || a == "--rules":
			if rulesPath, ok = next(); !ok {
				return 2
			}
		case a == "-o" || a == "--output" || a == "--out":
			if outPath, ok = next(); !ok {
				return 2
			}
		case a == "--json" || a == "--csv" || a == "--pdf":
			format = a[2:]
			i++
		case a == "--peer":
			i++
			var grp []string
			for i < len(args) && !strings.HasPrefix(args[i], "-") {
				grp = append(grp, args[i])
				i++
			}
			if len(grp) < 2 {
				fmt.Fprintln(os.Stderr, "error: --peer needs NAME FILE...")
				return 2
			}
			peers = append(peers, grp)
		case a == "-h" || a == "--help":
			usage()
			return 0
		case strings.HasPrefix(a, "-") && a != "-":
			fmt.Fprintf(os.Stderr, "error: unknown argument %q\n", a)
			usage()
			return 2
		default:
			files = append(files, a)
			i++
		}
	}
	if len(files) != 2 {
		fmt.Fprintln(os.Stderr, "error: diff needs exactly two config files: OLD NEW")
		usage()
		return 2
	}
	if format == "pdf" && outPath == "" {
		fmt.Fprintln(os.Stderr, "error: --pdf needs -o FILE")
		return 2
	}
	rs, err := audit.Load(rulesPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	build := func(file string) (diff.Side, error) {
		groups := [][]string{{name, file}}
		groups = append(groups, peers...)
		specs, err := project.BuildSpecs(groups, nil, "")
		if err != nil {
			return diff.Side{}, err
		}
		top, sites, err := project.BuildProject(specs, vendor)
		if err != nil {
			return diff.Side{}, err
		}
		site := top.Sites[0]
		side := diff.Side{Label: file, Site: site, Links: top.Links, Paths: pathsOf(top, site.ID)}
		side.Findings = audit.Run(&top.Sites[0], sites[0].Ctx, rs)
		return side, nil
	}
	oldSide, err := build(files[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	newSide, err := build(files[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if oldSide.Site.Meta.Vendor != newSide.Site.Meta.Vendor {
		fmt.Fprintf(os.Stderr, "error: the two configs are from different vendors (%s, %s)\n",
			oldSide.Site.Meta.Vendor, newSide.Site.Meta.Vendor)
		return 1
	}
	res := diff.Compare(oldSide, newSide)
	res.Meta.Site = name

	if format != "" {
		rep := auditexport.NewDiffReport(res, time.Now().UTC().Format("2006-01-02 15:04:05 UTC"), version, rs.Version)
		var buf bytes.Buffer
		if err := auditexport.WriteDiff(&buf, format, rep); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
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
		printDiff(res)
	}
	if res.Identical() {
		return 0
	}
	return 3
}

// pathsOf keeps the paths that touch the compared site.
func pathsOf(top *model.TopLevel, site string) []model.Path {
	var out []model.Path
	for _, p := range top.Paths {
		if p.FromSite == site || p.ToSite == site {
			out = append(out, p)
		}
	}
	return out
}

func printDiff(r *diff.Result) {
	fmt.Printf("== %s (%s): %s%s → %s%s ==\n", r.Meta.Site, r.Meta.Vendor,
		r.Meta.OldLabel, dateSuffix(r.Meta.OldDate), r.Meta.NewLabel, dateSuffix(r.Meta.NewDate))
	if r.Identical() {
		fmt.Println("  no differences")
		return
	}
	s := r.Summary()
	tally := func(name string, c diff.Counts) {
		if c.Added+c.Removed+c.Changed > 0 {
			fmt.Printf("  %-10s +%d -%d ~%d\n", name, c.Added, c.Removed, c.Changed)
		}
	}
	tally("policies", s.Policies)
	tally("addresses", s.Addresses)
	tally("services", s.Services)
	tally("zones", s.Zones)
	tally("vpn", s.VPN)
	tally("paths", s.Paths)
	tally("links", s.Links)
	fmt.Printf("  findings   %d new, %d resolved, %d unchanged\n", s.NewFind, s.ResFind, r.Findings.Unchanged)

	sym := map[string]string{diff.Added: "+", diff.Removed: "-", diff.Changed: "~"}
	fields := func(fc []diff.FieldChange) {
		for _, f := range fc {
			fmt.Printf("        %s: %s → %s\n", f.Field, dash(f.Old), dash(f.New))
		}
	}
	if len(r.Findings.New)+len(r.Findings.Resolved) > 0 {
		fmt.Println("\nFindings")
		for _, f := range r.Findings.New {
			fmt.Printf("  + %-8s %s — %s  [%s]\n", strings.ToUpper(f.Severity), f.Title, f.Text, f.Ref)
		}
		for _, f := range r.Findings.Resolved {
			fmt.Printf("  - %-8s %s — %s  [%s]\n", strings.ToUpper(f.Severity), f.Title, f.Text, f.Ref)
		}
	}
	if len(r.Paths) > 0 {
		fmt.Println("\nEnd-to-end paths")
		for _, p := range r.Paths {
			fmt.Printf("  %s %s/%s → %s/%s via %s: %s → %s", sym[p.Kind], p.FromSite, p.FromZone, p.ToSite, p.ToZone, p.Tunnel,
				strings.Join(p.Src, ", "), strings.Join(p.Dst, ", "))
			switch p.Kind {
			case diff.Changed:
				fmt.Printf("  (services %s → %s)", dash(p.OldServices), dash(p.NewServices))
			case diff.Added:
				fmt.Printf("  (services %s)", dash(p.NewServices))
			default:
				fmt.Printf("  (services %s)", dash(p.OldServices))
			}
			fmt.Println()
		}
	}
	if len(r.Links) > 0 {
		fmt.Println("\nTunnel links")
		for _, l := range r.Links {
			fmt.Printf("  %s %s ↔ %s  %s\n", sym[l.Kind], l.A, l.B, l.Mismatch)
		}
	}
	if len(r.Policies) > 0 {
		fmt.Println("\nPolicies")
		for _, p := range r.Policies {
			label := "policy " + model.PolicyNum(firstNonEmpty(p.NewID, p.OldID))
			if p.Name != "" {
				label += " " + p.Name
			}
			extra := ""
			if p.Moved {
				extra = fmt.Sprintf("  (moved %d → %d)", p.OldPos, p.NewPos)
			}
			fmt.Printf("  %s %s%s\n", sym[p.Kind], label, extra)
			fields(p.Fields)
		}
	}
	section := func(title string, cs []diff.Change) {
		if len(cs) == 0 {
			return
		}
		fmt.Println("\n" + title)
		for _, c := range cs {
			fmt.Printf("  %s %s\n", sym[c.Kind], c.Name)
			fields(c.Fields)
		}
	}
	section("Address objects", r.Addresses)
	section("Services", r.Services)
	section("Zones", r.Zones)
	section("VPN", r.VPN)
}

func dateSuffix(d string) string {
	if d == "" {
		return ""
	}
	return " (" + d + ")"
}

func dash(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
