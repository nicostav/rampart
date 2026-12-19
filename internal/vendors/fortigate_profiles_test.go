package vendors

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// FG-2: FortiOS writes `utm-status` (hyphen) and attaches profiles directly; a policy
// with security profiles must not be flagged "no-inspection".
func TestFortigatePolicyProfiles(t *testing.T) {
	const cfg = `FGT #
config firewall policy
    edit 1
        set name "bare"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
    next
    edit 2
        set name "sensors"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        set ips-sensor "default"
    next
    edit 3
        set name "utm"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        set utm-status enable
        set av-profile "default"
    next
    edit 4
        set name "sslonly"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        set ssl-ssh-profile "certificate-inspection"
    next
end
`
	_, data := fgBuildText(t, cfg)
	want := map[string]bool{"bare": true, "sensors": false, "utm": false, "sslonly": true}
	n := 0
	for _, p := range data.Policies {
		w, ok := want[p.Name]
		if !ok {
			continue
		}
		n++
		got := slices.ContainsFunc(p.Flags, func(f model.Flag) bool { return f.Key == "no-inspection" })
		if got != w {
			t.Errorf("policy %q: no-inspection flag = %v, want %v", p.Name, got, w)
		}
		if !w && (p.UTMStatus == nil || *p.UTMStatus != "enable") {
			t.Errorf("policy %q: utm_status not enabled", p.Name)
		}
	}
	if n != len(want) {
		t.Fatalf("found %d of %d policies", n, len(want))
	}
}

// FG-1: multi-VDOM exports keep policies under `config vdom` / `edit <name>`.
func TestFortigateMultiVdom(t *testing.T) {
	const pol = `            config firewall policy
                edit 1
                    set name "%s-p"
                    set srcintf "lan"
                    set dstintf "wan1"
                    set srcaddr "all"
                    set dstaddr "all"
                    set action accept
                    set schedule "always"
                    set service "HTTPS"
                next
%s            end
`
	cfg := `config vdom
edit root
next
edit tenant
next
end
config global
config system global
    set hostname "FGT-MV"
end
end
config vdom
edit root
` + fmt.Sprintf(pol, "root", "") + `next
edit tenant
` + fmt.Sprintf(pol, "tenant1", `                edit 2
                    set name "tenant-p2"
                    set srcintf "lan"
                    set dstintf "wan1"
                    set srcaddr "all"
                    set dstaddr "all"
                    set action accept
                    set schedule "always"
                    set service "HTTPS"
                next
`) + `next
end
`
	_, data := fgBuildText(t, cfg)
	if len(data.Policies) != 2 {
		t.Fatalf("policies = %d, want the 2 of vdom tenant", len(data.Policies))
	}
	found := false
	for _, w := range data.Meta.Warnings {
		if strings.Contains(w, `analysed VDOM "tenant"`) && strings.Contains(w, "root (1 policies)") {
			found = true
		}
	}
	if !found {
		t.Errorf("warnings = %v", data.Meta.Warnings)
	}
}

// FG-3: phase-2 selectors given as subnet / range instead of address objects.
func TestFortigatePhase2LiteralSelectors(t *testing.T) {
	const cfg = `FGT #
config vpn ipsec phase1-interface
    edit "VPN_A"
        set interface "wan1"
        set remote-gw 198.51.100.20
        set proposal aes256-sha256
    next
end
config vpn ipsec phase2-interface
    edit "A_P2"
        set phase1name "VPN_A"
        set src-addr-type subnet
        set src-subnet 10.10.0.0 255.255.0.0
        set dst-addr-type range
        set dst-start-ip 10.20.0.10
        set dst-end-ip 10.20.0.20
    next
end
`
	ctx, data := fgBuildText(t, cfg)
	if len(ctx.Tunnels) != 1 {
		t.Fatalf("tunnels = %+v", ctx.Tunnels)
	}
	tu := ctx.Tunnels[0]
	if len(tu.Local) != 1 || tu.Local[0].String() != "10.10.0.0/16" {
		t.Errorf("local = %v", tu.Local)
	}
	if !fwanalysis.Overlaps(tu.Remote, []netip.Prefix{netip.MustParsePrefix("10.20.0.15/32")}) ||
		fwanalysis.Overlaps(tu.Remote, []netip.Prefix{netip.MustParsePrefix("10.20.0.30/32")}) {
		t.Errorf("remote range = %v", tu.Remote)
	}
	_ = data
}

// FG-4: srcaddr-negate / dstaddr-negate / service-negate invert the match; the rule is
// marked, gets no zone-mismatch, and is not reported as an any-source / ALL-service allow.
func TestFortigateNegatedPolicy(t *testing.T) {
	const cfg = `FGT #
config system interface
    edit "lan"
        set ip 10.10.0.1 255.255.255.0
    next
    edit "wan1"
        set ip 198.51.100.2 255.255.255.248
        set role wan
    next
end
config firewall address
    edit "N_OTHER"
        set subnet 172.16.0.0 255.255.0.0
    next
end
config firewall policy
    edit 1
        set name "neg"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "N_OTHER"
        set srcaddr-negate enable
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
`
	_, data := fgBuildText(t, cfg)
	p := data.Policies[0]
	if !p.Negated() {
		t.Fatalf("not negated: %+v", p.Conditions)
	}
	for _, f := range p.Flags {
		if f.Key == "zone-mismatch" || f.Key == "all-service" {
			t.Errorf("unexpected flag %s: %s", f.Key, f.Text)
		}
	}
	if !slices.ContainsFunc(p.Flags, func(f model.Flag) bool { return f.Key == "negated" }) {
		t.Error("negated flag missing")
	}
}

// FG-5 / FG-6: internet-service policies show what they match; ignored tables are reported.
func TestFortigateInternetServiceAndIgnoredTables(t *testing.T) {
	const cfg = `FGT #
config firewall policy
    edit 1
        set name "isdb"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set internet-service enable
        set internet-service-name "Google-Google.Search"
        set action accept
        set schedule "always"
    next
end
config firewall policy6
    edit 1
        set name "v6"
    next
end
config firewall local-in-policy
    edit 1
        set intf "wan1"
    next
    edit 2
        set intf "wan1"
    next
end
`
	_, data := fgBuildText(t, cfg)
	p := data.Policies[0]
	if !p.InternetService() || len(p.Dstaddr) != 1 || p.Dstaddr[0] != "internet-service:Google-Google.Search" {
		t.Errorf("dstaddr = %v, conditions = %v", p.Dstaddr, p.Conditions)
	}
	if strings.Contains(p.Summary, "reach  in") {
		t.Errorf("summary still empty: %q", p.Summary)
	}
	if _, ok := data.Addresses["internet-service:Google-Google.Search"]; !ok {
		t.Error("internet-service object missing from the address catalogue")
	}
	localIn := false
	for _, w := range data.Meta.Warnings {
		if strings.Contains(w, "IPv6 firewall policies") {
			t.Errorf("policy6 is parsed now, no warning expected: %q", w)
		}
		localIn = localIn || strings.Contains(w, "2 local-in policies")
	}
	if !localIn {
		t.Errorf("warnings = %v", data.Meta.Warnings)
	}
}

// FG-7..9: hostname from system global; zone kind from member interfaces / role.
func TestFortigateHostnameAndZoneKinds(t *testing.T) {
	const cfg = `config system global
    set hostname "FGT-EDGE"
end
config system interface
    edit "port1"
        set ip 203.0.113.2 255.255.255.248
        set role wan
    next
    edit "port2"
        set ip 10.0.0.1 255.255.255.0
    next
end
config system zone
    edit "OUTSIDE"
        set interface "port1"
    next
    edit "Z_SSL"
        set interface "ssl.root"
    next
end
config firewall policy
    edit 1
        set srcintf "OUTSIDE"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 2
        set srcintf "Z_SSL"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
`
	_, data := fgBuildText(t, cfg)
	if data.Meta.Hostname != "FGT-EDGE" {
		t.Errorf("hostname = %q", data.Meta.Hostname)
	}
	kinds := map[string]string{}
	for _, z := range data.Zones {
		kinds[z.Name] = z.Kind
	}
	if kinds["OUTSIDE"] != "wan" || kinds["Z_SSL"] != "sslvpn" {
		t.Errorf("kinds = %v", kinds)
	}
}

// FG-10: predefined services resolve to ports even when the export does not define them.
func TestFortigatePredefinedServices(t *testing.T) {
	o := &fgObjects{svc: map[string]*fgNode{}, svcgrp: map[string]*fgNode{}}
	a, ok := o.ServiceAtoms("HTTPS")
	if !ok || len(a) != 1 || a[0].Proto != "tcp" || a[0].Lo != 443 {
		t.Errorf("HTTPS = %v %v", a, ok)
	}
	if _, ok := o.ServiceAtoms("NO_SUCH_SERVICE"); ok {
		t.Error("unknown service must stay unknown")
	}
	if k := o.DescribeService("HTTPS").Kind; k != "service" {
		t.Errorf("kind = %s", k)
	}
}
