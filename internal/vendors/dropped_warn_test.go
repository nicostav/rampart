package vendors

import (
	"os"
	"strings"
	"testing"
)

func warnBuild(t *testing.T, vendor, content, name string) []string {
	t.Helper()
	path := t.TempDir() + "/" + name
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := Get(vendor)
	site, _, err := v.Build([]string{path}, "")
	if err != nil {
		t.Fatal(err)
	}
	return site.Meta.Warnings
}

func hasWarning(ws []string, sub string) bool {
	for _, w := range ws {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

func TestMikrotikWarnsAboutDisabledAddressListEntries(t *testing.T) {
	ws := warnBuild(t, "mikrotik", "/system identity\nset name=R\n/interface list\nadd name=LAN\n/ip firewall address-list\nadd address=10.0.0.1 disabled=yes list=SRV\nadd address=10.0.0.2 list=SRV\n", "r.rsc")
	if !hasWarning(ws, "1 disabled address-list entries are ignored: SRV (1)") {
		t.Errorf("warnings = %v", ws)
	}
}

func TestBsdWarnsAboutDisabledAliases(t *testing.T) {
	cfg := `<?xml version="1.0"?><pfsense><system><hostname>pf</hostname></system>
<interfaces><lan><if>em1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan></interfaces>
<aliases><alias><name>OLD</name><type>host</type><address>10.0.0.9</address><enabled>0</enabled></alias></aliases>
<filter/></pfsense>`
	ws := warnBuild(t, "pfsense", cfg, "c.xml")
	if !hasWarning(ws, "1 disabled alias(es) are ignored, rules naming them match nothing: OLD") {
		t.Errorf("warnings = %v", ws)
	}
}

func TestPanosWarnsAboutDisabledTunnels(t *testing.T) {
	raw, err := os.ReadFile(panHQ)
	if err != nil {
		t.Fatal(err)
	}
	txt := strings.Replace(string(raw), `<entry name="tun-dc">`, `<entry name="tun-dc"><disabled>yes</disabled>`, 1)
	if txt == string(raw) {
		t.Fatal("sample changed: tunnel entry not found")
	}
	ws := warnBuild(t, "panos", txt, "p.xml")
	if !hasWarning(ws, "1 disabled IPsec tunnel(s) are ignored: tun-dc") {
		t.Errorf("warnings = %v", ws)
	}
}
