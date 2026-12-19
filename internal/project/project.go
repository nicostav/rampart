// Package project orchestrates parsing: it mirrors the spec-building and
// per-site loop of the Python app.py main() and produces the TopLevel payload
// (data.json) shared by the CLI `parse` subcommand and the HTTP server.
package project

import (
	"fmt"
	"os"
	"strings"
	"time"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
	"rampart/internal/vendors"
)

// Spec is one site: optional name, its config files, optional counters JSON,
// and an optional forced vendor ("" or "auto" = auto-detect).
type Spec struct {
	Name     string
	Files    []string
	Counters string
	Vendor   string
}

// BuildSpecs mirrors app.py's argument handling: -s items where the first
// element may be a site name (when it is not an existing path); .json files
// in a site's list are treated as the counters file.
func BuildSpecs(siteArgs [][]string, configArgs []string, counters string) ([]Spec, error) {
	var specs []Spec
	for _, items := range siteArgs {
		if len(items) == 0 {
			return nil, fmt.Errorf("empty -s group")
		}
		name := ""
		files := items
		if _, err := os.Stat(items[0]); err != nil {
			name, files = items[0], items[1:]
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("site %s: no files given", name)
		}
		cfg, cnt := splitCounters(files)
		if cnt == "" {
			cnt = counters
		}
		if missing := missingFiles(cfg); len(missing) > 0 {
			return nil, fmt.Errorf("site %s: missing files %v", name, missing)
		}
		specs = append(specs, Spec{Name: name, Files: cfg, Counters: cnt})
	}
	if len(configArgs) > 0 {
		if missing := missingFiles(configArgs); len(missing) > 0 {
			return nil, fmt.Errorf("missing files %v", missing)
		}
		cfg, cnt := splitCounters(configArgs)
		if cnt == "" {
			cnt = counters
		}
		specs = append(specs, Spec{Files: cfg, Counters: cnt})
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("no export files found – pass them with -s or -c")
	}
	return specs, nil
}

func splitCounters(files []string) (cfg []string, counters string) {
	for _, f := range files {
		if strings.HasSuffix(f, ".json") {
			counters = f
		} else {
			cfg = append(cfg, f)
		}
	}
	return cfg, counters
}

func missingFiles(files []string) []string {
	var out []string
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			out = append(out, f)
		}
	}
	return out
}

// BuildProject parses every spec with its vendor (auto-detected per site
// unless vendorMode is forced), links the sites and returns the data.json
// payload plus the per-site contexts. Port of app.py main() lines 83-109.
func BuildProject(specs []Spec, vendorMode string) (*model.TopLevel, []fwanalysis.SiteCtx, error) {
	now := time.Now().Format("2006-01-02T15:04:05")
	var sites []fwanalysis.SiteCtx
	seen := map[string]bool{}
	for _, sp := range specs {
		vendor := vendorMode
		if vendor == "auto" && sp.Vendor != "" && sp.Vendor != "auto" {
			vendor = sp.Vendor
		}
		if vendor == "auto" {
			var derr error
			vendor, derr = vendors.Detect(sp.Files)
			if derr != nil {
				return nil, nil, fmt.Errorf("site %s: %w", sp.Name, derr)
			}
		}
		v, ok := vendors.Get(vendor)
		if !ok {
			return nil, nil, vendors.ErrNoVendors(vendor)
		}
		if err := vendors.CheckMismatch(vendor, sp.Files); err != nil {
			return nil, nil, fmt.Errorf("site %s: %w", sp.Name, err)
		}
		data, ctx, err := v.Build(sp.Files, sp.Counters)
		if err != nil {
			return nil, nil, fmt.Errorf("site %s: %w", sp.Name, err)
		}
		id := sp.Name
		if id == "" {
			id = data.Meta.Hostname
		}
		for seen[id] {
			id += "'"
		}
		seen[id] = true
		data.ID = id
		data.Meta.Generated = now
		sites = append(sites, fwanalysis.SiteCtx{ID: id, Ctx: ctx})
		fmt.Fprintf(os.Stderr, "[+] Site %s (%s): %s – %d policies, %d zones, %d objects\n",
			id, vendor, strings.Join(data.Meta.Sources, ", "),
			len(data.Policies), len(data.Zones), len(data.Addresses))
		for _, w := range data.Meta.Warnings {
			fmt.Fprintf(os.Stderr, "[!] %s: %s\n", id, w)
		}
	}
	links, paths, oneSided, err := fwanalysis.LinkSites(sites)
	if err != nil {
		return nil, nil, err
	}
	out := &model.TopLevel{
		Generated: now,
		Links:     links,
		Paths:     paths,
		OneSided:  oneSided,
	}
	for _, s := range sites {
		out.Sites = append(out.Sites, *s.Ctx.Data)
	}
	model.Normalize(out) // nil slices/maps -> [] / {} to match Python JSON shape
	return out, sites, nil
}
