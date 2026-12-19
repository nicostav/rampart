package demo

import (
	"os"
	"path/filepath"
	"testing"

	"rampart/internal/fwanalysis"
	"rampart/internal/vendors"
)

// Every demo file parses with its vendor, and the dual-stack FortiGate pair links
// into IPv4 and IPv6 paths.
func TestDemoFilesParseAndDualStackPairLinks(t *testing.T) {
	set, err := Set()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctxs := map[string]*fwanalysis.Ctx{}
	for _, fw := range set {
		v, ok := vendors.Get(fw.Vendor)
		if !ok {
			t.Fatalf("%s: vendor %q not registered", fw.Name, fw.Vendor)
		}
		f := filepath.Join(dir, fw.File)
		if err := os.WriteFile(f, fw.Data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, ctx, err := v.Build([]string{f}, "")
		if err != nil {
			t.Fatalf("%s: %v", fw.Name, err)
		}
		ctxs[fw.Name] = ctx
	}
	hq, br := ctxs["FortiGate HQ (dual-stack)"], ctxs["FortiGate Branch (dual-stack)"]
	if hq == nil || br == nil {
		t.Fatal("dual-stack FortiGate pair missing from the demo set")
	}
	links, paths, _, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{{ID: "HQ", Ctx: hq}, {ID: "BR", Ctx: br}})
	if err != nil {
		t.Fatal(err)
	}
	var v4, v6 int
	for _, p := range paths {
		if p.Family == "ipv6" {
			v6++
		} else {
			v4++
		}
	}
	if len(links) != 1 || v4 == 0 || v6 == 0 {
		t.Errorf("links=%d, IPv4 paths=%d, IPv6 paths=%d; want 1 link and paths in both families", len(links), v4, v6)
	}
}
