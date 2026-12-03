package vendors

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
)

const mtMatchCfg = `/ip address
add address=10.0.0.1/24 interface=lan
add address=203.0.113.2/29 interface=wan
/ip firewall address-list
add address=10.0.0.10-10.0.0.20 list=RANGE
add address=10.0.0.50 disabled=yes list=OFF
add address=10.0.0.60 list=ON
/ip firewall filter
add action=accept chain=forward src-address=!10.9.0.0/16 in-interface=lan out-interface=wan
add action=accept chain=forward src-address-list=RANGE
add action=accept chain=forward connection-state=established,related
add action=accept chain=forward protocol=tcp dst-port=!22
`

// MT-5/6/7/9: negation, ranges, disabled list entries, reply-only rules.
func TestMikrotikMatchForms(t *testing.T) {
	f := filepath.Join(t.TempDir(), "cfg.rsc")
	if err := os.WriteFile(f, []byte(mtMatchCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := Get("mikrotik")
	site, ctx, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	ps := site.Policies
	if !ps[0].Negated() || ps[0].Srcaddr[0] != "10.9.0.0/16" {
		t.Errorf("rule1 = %v %v", ps[0].Conditions, ps[0].Srcaddr)
	}
	if !ps[3].Negated() {
		t.Errorf("rule4 conditions = %v", ps[3].Conditions)
	}
	nets := ctx.Obj.Nets("RANGE")
	if !fwanalysis.Overlaps(nets, []netip.Prefix{netip.MustParsePrefix("10.0.0.15/32")}) ||
		fwanalysis.Overlaps(nets, []netip.Prefix{netip.MustParsePrefix("10.0.0.30/32")}) {
		t.Errorf("range nets = %v", nets)
	}
	if len(ctx.Obj.Nets("OFF")) != 0 {
		t.Error("disabled address-list entry still resolves")
	}
	if len(ctx.Obj.Nets("ON")) != 1 {
		t.Errorf("ON = %v", ctx.Obj.Nets("ON"))
	}
	for _, f := range ps[2].Flags {
		if f.Key == "all-service" {
			t.Error("reply-only rule flagged all-service")
		}
	}
}

// MT-4: interface lists composed with include= / exclude=.
func TestMikrotikIncludeInterfaceLists(t *testing.T) {
	const cfg = `/interface list
add name=USERS
add name=MGMT
add exclude=MGMT include=USERS,MGMT name=TRUSTED
/interface list member
add interface=vlan10 list=USERS
add interface=vlan99 list=MGMT
/ip address
add address=10.10.0.1/24 interface=vlan10
add address=10.99.0.1/24 interface=vlan99
/ip firewall filter
add action=accept chain=forward in-interface-list=TRUSTED out-interface=vlan99
add action=accept chain=forward in-interface-list=USERS out-interface=vlan99
`
	site := buildText(t, "mikrotik", cfg)
	for _, z := range site.Zones {
		if z.Name == "TRUSTED" && len(z.Subnets) != 1 {
			t.Errorf("TRUSTED subnets = %v", z.Subnets)
		}
	}
}

// MT-8/10: ignored tables are reported; the masquerade uplink is a WAN zone whatever it is called.
func TestMikrotikUplinkKindAndIgnoredTables(t *testing.T) {
	const cfg = `/interface list
add name=UPLINK
add name=LAN
/interface list member
add interface=ether1 list=UPLINK
add interface=bridge list=LAN
/ip address
add address=10.0.0.1/24 interface=bridge
add address=203.0.113.2/29 interface=ether1
/ip firewall nat
add action=masquerade chain=srcnat out-interface-list=UPLINK
/ip firewall mangle
add action=mark-routing chain=prerouting new-routing-mark=x
/ipv6 firewall filter
add action=drop chain=input
add action=accept chain=forward
/ip firewall filter
add action=accept chain=forward in-interface-list=UPLINK
`
	site := buildText(t, "mikrotik", cfg)
	kinds := map[string]string{}
	for _, z := range site.Zones {
		kinds[z.Name] = z.Kind
	}
	if kinds["UPLINK"] != "wan" {
		t.Errorf("kinds = %v", kinds)
	}
	var m, v6 bool
	for _, w := range site.Meta.Warnings {
		m = m || strings.Contains(w, "1 /ip firewall mangle")
		v6 = v6 || strings.Contains(w, "2 IPv6 firewall filter")
	}
	if !m || !v6 {
		t.Errorf("warnings = %v", site.Meta.Warnings)
	}
}

// MT-14/15/11: static routes feed zone subnets, `set [ find ]` leaves no junk keys, and a
// masquerade limited to some destinations does not mark every rule as NATed.
func TestMikrotikRoutesFindAndPartialMasquerade(t *testing.T) {
	const cfg = `/ip address
add address=10.0.0.1/24 interface=lan
add address=203.0.113.2/29 interface=wan
/ip route
add dst-address=172.16.5.0/24 gateway=10.0.0.254
add dst-address=0.0.0.0/0 gateway=203.0.113.1
/ip firewall nat
add action=masquerade chain=srcnat dst-address=8.8.8.0/24 out-interface=wan
/ip firewall filter
add action=accept chain=forward in-interface=lan out-interface=wan
`
	f := filepath.Join(t.TempDir(), "c.rsc")
	if err := os.WriteFile(f, []byte(cfg+"/ip service\nset [ find default=yes ] port=8022\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := Get("mikrotik")
	site, _, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range site.Zones {
		if z.Name == "lan" {
			found := false
			for _, s := range z.Subnets {
				found = found || strings.Contains(strings.Join(s.Values, " "), "172.16.5.0/24")
			}
			if !found {
				t.Errorf("lan subnets = %+v", z.Subnets)
			}
		}
	}
	if site.Policies[0].Nat == "enable" {
		t.Error("partial masquerade claimed as NAT")
	}
	if got := mtKV([]string{"[", "find", "default=yes", "]", "port=1"}); len(got) != 2 {
		t.Errorf("mtKV = %v", got)
	}
}
