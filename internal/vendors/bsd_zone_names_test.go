package vendors

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Zones carry the interface description, not the config key (opt1, ...).
// Missing, duplicate and clashing descriptions fall back so names stay unique.
func TestBsZonesUseInterfaceDescription(t *testing.T) {
	xml := `<?xml version="1.0"?>
<pfsense><system><hostname>x</hostname></system>
<interfaces>
 <wan><enable>1</enable><if>igb0</if><descr>WAN</descr><ipaddr>198.51.100.2</ipaddr><subnet>29</subnet></wan>
 <lan><enable>1</enable><if>igb1</if><descr>Users</descr><ipaddr>10.1.0.1</ipaddr><subnet>24</subnet></lan>
 <opt1><enable>1</enable><if>igb2</if><descr>Servers</descr><ipaddr>10.2.0.1</ipaddr><subnet>24</subnet></opt1>
 <opt2><enable>1</enable><if>igb3</if><descr>Servers</descr><ipaddr>10.3.0.1</ipaddr><subnet>24</subnet></opt2>
 <opt3><enable>1</enable><if>igb4</if><descr>lan</descr><ipaddr>10.4.0.1</ipaddr><subnet>24</subnet></opt3>
 <opt4><enable>1</enable><if>igb5</if><ipaddr>10.5.0.1</ipaddr><subnet>24</subnet></opt4>
</interfaces>
<filter><rule><type>pass</type><interface>opt1</interface><ipprotocol>inet</ipprotocol>
 <source><network>opt1</network></source><destination><any/></destination><descr>out</descr></rule></filter>
</pfsense>`
	f := filepath.Join(t.TempDir(), "pf.xml")
	if err := os.WriteFile(f, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := Get(pfsenseVendor)
	data, _, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	kinds := map[string]string{}
	for _, z := range data.Zones {
		names = append(names, z.Name)
		kinds[z.Name] = z.Kind
	}
	for _, want := range []string{"WAN", "Users", "Servers", "Servers (opt2)", "lan (opt3)", "opt4"} {
		if !slices.Contains(names, want) {
			t.Errorf("zones %v miss %q", names, want)
		}
	}
	if slices.Contains(names, "opt1") || slices.Contains(names, "lan") {
		t.Errorf("config keys must not stay zone names: %v", names)
	}
	if kinds["WAN"] != "wan" {
		t.Errorf("WAN kind = %q", kinds["WAN"])
	}
	if p := data.Policies[0]; !slices.Equal(p.Srcintf, []string{"Servers"}) {
		t.Errorf("rule interface = %v, want [Servers]", p.Srcintf)
	}
}

// "any" / "(any)" only mean a rule names no interface; they are not zones.
func TestNoAnyPseudoZones(t *testing.T) {
	for _, f := range []string{"pf_hq.xml", "opnsense_branch.xml", "fgt_hq.txt", "mt_hq.rsc", "panos_hq.xml"} {
		files := []string{filepath.Join("../../testdata/samples", f)}
		name, err := Detect(files)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := Get(name)
		data, _, err := v.Build(files, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, z := range data.Zones {
			if z.Name == "any" || z.Name == "(any)" {
				t.Errorf("%s: zone list contains %q", f, z.Name)
			}
		}
	}
}

// A rule without a concrete destination allows every destination: its
// destination zone stays (any) instead of being guessed as the WAN.
func TestBsAnyDestinationStaysAny(t *testing.T) {
	files := []string{"../../testdata/samples/pf_hq.xml"}
	v, _ := Get(pfsenseVendor)
	data, _, err := v.Build(files, "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range data.Policies {
		if p.Implicit || p.Action != "accept" || !slices.Equal(p.Dstaddr, []string{"all"}) {
			continue
		}
		found = true
		if !slices.Equal(p.Dstintf, []string{"(any)"}) {
			t.Errorf("policy %s: dstintf = %v, want [(any)]", p.ID, p.Dstintf)
		}
	}
	if !found {
		t.Skip("sample has no accept rule with an any destination")
	}
}
