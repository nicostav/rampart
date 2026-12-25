package demo

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"rampart/internal/diff"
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
	for _, pair := range [][2]string{{"FortiGate HQ (dual-stack)", "FortiGate Branch (dual-stack)"}, {"MikroTik HQ (dual-stack)", "MikroTik Branch (dual-stack)"}, {"pfSense HQ (dual-stack)", "OPNsense Branch (dual-stack)"}, {"MikroTik Lab (prefix delegation)", "MikroTik Lab Peer"}, {"OPNsense Lab (VTI, client pool)", "OPNsense Lab Peer"}} {
		checkDualStackPair(t, ctxs[pair[0]], ctxs[pair[1]])
	}
}

func checkDualStackPair(t *testing.T, hq, br *fwanalysis.Ctx) {
	t.Helper()
	if hq == nil || br == nil {
		t.Fatal("dual-stack pair missing from the demo set")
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

// A demo file that is a copy of a samples/ file (same name) must stay identical to it: the
// copies exist only because samples/ is not part of the image.
func TestDemoFilesMatchSamples(t *testing.T) {
	set, err := Set()
	if err != nil {
		t.Fatal(err)
	}
	var checked int
	for _, fw := range set {
		b, err := os.ReadFile(filepath.Join("..", "..", "samples", fw.File))
		if err != nil {
			continue // a demo-only file (renamed or not in samples/)
		}
		checked++
		if !bytes.Equal(b, fw.Data) {
			t.Errorf("internal/demo/files/%s differs from samples/%s: keep the copy in sync", fw.File, fw.File)
		}
	}
	if checked == 0 {
		t.Error("no demo file has a samples/ counterpart: the check is not running")
	}
}

// A firewall with an older version has two parseable versions that differ, so
// the config compare has something to show in the demo.
func TestDemoOlderVersionsParseAndDiffer(t *testing.T) {
	set, err := Set()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var checked int
	for _, fw := range set {
		if fw.PrevFile == "" {
			continue
		}
		checked++
		v, _ := vendors.Get(fw.Vendor)
		var sides [2]diff.Side
		for i, f := range []struct {
			name string
			data []byte
		}{{fw.PrevFile, fw.PrevData}, {fw.File, fw.Data}} {
			p := filepath.Join(dir, f.name)
			if err := os.WriteFile(p, f.data, 0o600); err != nil {
				t.Fatal(err)
			}
			site, _, err := v.Build([]string{p}, "")
			if err != nil {
				t.Fatalf("%s: %v", f.name, err)
			}
			sides[i] = diff.Side{Label: f.name, Site: *site}
		}
		if r := diff.Compare(sides[0], sides[1]); r.Identical() || len(r.Policies) == 0 {
			t.Errorf("%s: the older version should differ from the current one: %+v", fw.Name, r.Summary())
		}
	}
	if checked == 0 {
		t.Error("no demo firewall has an older version: the check is not running")
	}
}
