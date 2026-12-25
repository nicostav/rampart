// Package demo embeds a small set of synthetic firewall exports that
// `rampart load-demo` puts into a "Demo" tenant, so a fresh installation has
// something to look at. All data is synthetic (documentation address ranges,
// *.example domains, placeholder secrets). The files are copies of selected
// samples/ files (samples/ itself is not part of the image); a test keeps them
// parseable.
package demo

import (
	"embed"
	"fmt"
)

//go:embed files/*
var files embed.FS

// Firewall is one demo firewall with its active config export and, for some,
// an older version of it (PrevFile) that is uploaded but not active, so the
// config compare has two versions to work with.
type Firewall struct {
	Name     string
	Vendor   string
	File     string
	Data     []byte
	PrevFile string
	PrevData []byte
}

type entry struct{ name, vendor, file, prev string }

// The sets that belong together (and link into end-to-end VPN paths) when
// reviewed together: Valdoran HQ/BR1/BR2, Bern/Zurich, PAN-OS HQ/Branch, the dual-stack FortiGate, MikroTik and pfSense/OPNsense and PAN-OS pairs,
// and the two lab pairs exported from real MikroTik and OPNsense lab devices (the OPNsense lab shows a VTI, a client
// pool, a transport-mode child and a delegated IPv6 prefix; both labs have a deliberately weak tunnel).
var set = []entry{
	{"Valdoran HQ", "fortigate", "valdoran_hq_fortigate.conf", ""},
	{"Valdoran Branch 1", "opnsense", "valdoran_br1_opnsense.xml", ""},
	{"Valdoran Branch 2", "mikrotik", "valdoran_br2_mikrotik.rsc", ""},
	{"Bern", "pfsense", "config-fw-bern-01-pfsense.xml", ""},
	{"Zurich", "opnsense", "config-fw-zrh-01-opnsense.xml", ""},
	{"PAN-OS HQ (experimental)", "panos", "panos_hq.xml", ""},
	{"PAN-OS Branch (experimental)", "panos", "panos_branch.xml", ""},
	{"FortiGate HQ (dual-stack)", "fortigate", "fortigate_hq_dualstack.conf", ""},
	{"FortiGate Branch (dual-stack)", "fortigate", "fortigate_branch_dualstack.conf", ""},
	{"MikroTik HQ (dual-stack)", "mikrotik", "mikrotik_hq_dualstack.rsc", "mikrotik_hq_dualstack_prev.rsc"},
	{"MikroTik Branch (dual-stack)", "mikrotik", "mikrotik_branch_dualstack.rsc", ""},
	{"pfSense HQ (dual-stack)", "pfsense", "pfsense_hq_dualstack.xml", ""},
	{"OPNsense Branch (dual-stack)", "opnsense", "opnsense_branch_dualstack.xml", ""},
	{"PAN-OS HQ (dual-stack, experimental)", "panos", "panos_hq_dualstack.xml", ""},
	{"PAN-OS Branch (dual-stack, experimental)", "panos", "panos_branch_dualstack.xml", ""},
	{"MikroTik Lab (prefix delegation)", "mikrotik", "mikrotik_lab_pd.rsc", ""},
	{"MikroTik Lab Peer", "mikrotik", "mikrotik_lab_peer.rsc", ""},
	{"OPNsense Lab (VTI, client pool)", "opnsense", "opnsense_lab_ext.xml", ""},
	{"OPNsense Lab Peer", "opnsense", "opnsense_swanctl_peer.xml", ""},
}

// Set returns the demo firewalls with their file contents.
func Set() ([]Firewall, error) {
	out := make([]Firewall, 0, len(set))
	for _, e := range set {
		b, err := files.ReadFile("files/" + e.file)
		if err != nil {
			return nil, fmt.Errorf("demo file %s: %w", e.file, err)
		}
		fw := Firewall{Name: e.name, Vendor: e.vendor, File: e.file, Data: b}
		if e.prev != "" {
			if fw.PrevData, err = files.ReadFile("files/" + e.prev); err != nil {
				return nil, fmt.Errorf("demo file %s: %w", e.prev, err)
			}
			fw.PrevFile = e.prev
		}
		out = append(out, fw)
	}
	return out, nil
}
