package vendors

// inheritedZoneObjects returns, per zone, the address objects that are
// (transitively) members of a group used in a rule on that zone. It is used
// only for the Objects table (model.Address.Zones): members show the zone of
// their group. It deliberately does not touch zoneB.objects, so the zone
// boxes and the zone-mismatch checks keep listing only objects that appear
// directly in rules.
func inheritedZoneObjects(zoneOrder []string, zoneIdx map[string]*zoneB, describe func(string) *addrDesc) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, zn := range zoneOrder {
		zb := zoneIdx[zn]
		if zb == nil {
			continue
		}
		set := map[string]bool{}
		seen := map[string]bool{}
		var walk func(name string)
		walk = func(name string) {
			if seen[name] {
				return
			}
			seen[name] = true
			d := describe(name)
			if d == nil || d.Kind != "group" {
				return
			}
			for _, m := range d.Members {
				set[m] = true
				walk(m)
			}
		}
		for name := range zb.objects {
			walk(name)
		}
		out[zn] = set
	}
	return out
}

// zoneMismatchExempt reports whether a zone kind has no meaningful "known
// subnets" for the zone-mismatch check: the uplink subnet of a WAN says nothing
// about which internet addresses are reachable through it, and WireGuard
// interfaces route whatever AllowedIPs list. Checking them only yields false flags.
func zoneMismatchExempt(kind string) bool {
	return kind == "wan" || kind == "wireguard"
}
