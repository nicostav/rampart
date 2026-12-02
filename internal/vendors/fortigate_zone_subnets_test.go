package vendors

import (
	"slices"
	"testing"
)

// Zones without interface-subnet objects get their subnets from the addresses
// of their member interfaces and from static routes via them.
func TestFortiGateZoneSubnetsFromInterfacesAndRoutes(t *testing.T) {
	_, data := fgBuildText(t, `FGT #
config system interface
    edit "wan1"
        set ip 203.0.113.10 255.255.255.248
        set role wan
    next
    edit "port1"
        set ip 10.1.0.1 255.255.255.0
    next
    edit "port2"
        set ip 10.2.0.1 255.255.255.0
    next
end
config system zone
    edit "Z_LAN"
        set interface "port1" "port2"
    next
end
config router static
    edit 1
        set dst 10.9.0.0 255.255.0.0
        set device "port1"
    next
    edit 2
        set gateway 203.0.113.9
        set device "wan1"
    next
end
config firewall policy
    edit 1
        set name "lan-out"
        set srcintf "Z_LAN"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
`)
	subnets := map[string][]string{}
	source := map[string]string{}
	for _, z := range data.Zones {
		for _, sn := range z.Subnets {
			subnets[z.Name] = append(subnets[z.Name], sn.Values...)
		}
		source[z.Name] = z.SubnetSource
	}
	for _, want := range []string{"10.1.0.0/24", "10.2.0.0/24", "10.9.0.0/16"} {
		if !slices.Contains(subnets["Z_LAN"], want) {
			t.Errorf("Z_LAN subnets = %v, missing %s", subnets["Z_LAN"], want)
		}
	}
	if source["Z_LAN"] != "interface addresses + static routes" {
		t.Errorf("Z_LAN subnet source = %q", source["Z_LAN"])
	}
	if len(subnets["wan1"]) != 0 {
		t.Errorf("a WAN zone must not get its interface subnet, got %v", subnets["wan1"])
	}
}
