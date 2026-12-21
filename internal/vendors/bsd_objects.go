package vendors

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// bsObjects is the pfSense/OPNsense address/service catalog implementing
// fwanalysis.Objects, mirroring mtObjects: interface subnets become
// "<iface>-subnet" objects, <aliases> become address groups / port services,
// and literal CIDRs used in rules are registered on first reference.

type bsSvc struct {
	atoms []fwanalysis.Atom
}

type bsObjects struct {
	frozen      bool
	tree        *bsNode
	addr        map[string]*addrDesc
	order       []string
	svc         map[string]*bsSvc
	svcO        []string
	portAliases map[string][]string // ports alias name -> port specs
	ifaceNames  []string            // logical interface names (wan, lan, opt1, …)
}

func newBsObjects(tree *bsNode) *bsObjects {
	o := &bsObjects{
		tree:        tree,
		addr:        map[string]*addrDesc{},
		svc:         map[string]*bsSvc{},
		portAliases: map[string][]string{},
	}

	// ---- interfaces: "<iface>-subnet" objects (like MT /ip address) ----
	enabledIf := map[string]bool{}
	for _, c := range tree.at("interfaces").kids("") {
		name := c.Name
		if name == "" {
			continue
		}
		o.ifaceNames = append(o.ifaceNames, name)
		if !bsIsTrue(c, "enable") {
			continue // disabled interface: no subnet
		}
		// one "<iface>-subnet" object carries the IPv4 and the IPv6 prefix of the interface
		addIfaceSubnet := func(ip, bits string) {
			if ip == "" || bits == "" {
				return
			}
			net, ok := toNet(ip + "/" + bits)
			if !ok || (net.Addr().Is6() && net.Addr().IsLinkLocalUnicast()) {
				return
			}
			val := net.String()
			if net.Bits() == net.Addr().BitLen() {
				val += " (host)"
			}
			val += fmt.Sprintf(" (subnet of interface %s)", name)
			d, ok := o.addr[name+"-subnet"]
			if !ok {
				d = &addrDesc{Name: name + "-subnet", Kind: "address", Type: "interface-subnet",
					Interface: ptrStr(name), Comment: ptrStr(c.val("descr"))}
				o.setAddr(name+"-subnet", d)
			}
			d.Values = append(d.Values, val)
			if net.Bits() != 0 {
				d.Nets = append(d.Nets, net)
			}
		}
		addIfaceSubnet(c.val("ipaddr"), c.val("subnet"))
		addIfaceSubnet(c.val("ipaddrv6"), c.val("subnetv6"))
		enabledIf[name] = true
		// "<iface>ip" in a rule means this firewall's own address on the interface, not its subnet
		for _, ip := range []string{c.val("ipaddr"), c.val("ipaddrv6")} {
			a, err := netip.ParseAddr(ip)
			if err != nil || (a.Is6() && a.IsLinkLocalUnicast()) {
				continue
			}
			h := netip.PrefixFrom(a, a.BitLen())
			d, ok := o.addr[name+"-address"]
			if !ok {
				d = &addrDesc{Name: name + "-address", Kind: "address", Type: "interface-address",
					Interface: ptrStr(name), Comment: ptrStr(c.val("descr"))}
				o.setAddr(name+"-address", d)
			}
			d.Values = append(d.Values, h.String()+fmt.Sprintf(" (address of interface %s)", name))
			d.Nets = append(d.Nets, h)
		}
	}
	// virtual IPs (IP alias / CARP) on an interface: further subnets that belong to its zone
	for _, v := range tree.at("virtualip").kids("vip") {
		ifn := v.val("interface")
		if !enabledIf[ifn] {
			continue
		}
		net, ok := toNet(v.val("subnet") + "/" + v.val("subnet_bits"))
		if !ok {
			continue
		}
		net = net.Masked()
		name := ifn + "-subnet-" + net.String()
		if _, taken := o.addr[name]; taken {
			continue
		}
		var nets []netip.Prefix
		if net.Bits() != 0 {
			nets = []netip.Prefix{net}
		}
		o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: "interface-subnet",
			Values: []string{net.String() + fmt.Sprintf(" (virtual IP on interface %s)", ifn)}, Nets: nets,
			Interface: ptrStr(ifn), Comment: ptrStr(v.val("descr"))})
	}

	// "(self)" = all local interface subnets (common in block-self rules)
	var selfMembers []string
	for _, n := range o.ifaceNames {
		if _, ok := o.addr[n+"-subnet"]; ok {
			selfMembers = append(selfMembers, n+"-subnet")
		}
	}
	if len(selfMembers) > 0 {
		o.setAddr("(self)", &addrDesc{Name: "(self)", Kind: "group", Type: "group",
			Members: selfMembers, Comment: ptrStr("this firewall (all interface subnets)")})
	}

	// ---- aliases ----
	// Two shapes exist: classic pfSense (<aliases><alias> with <address>/
	// <descr>) and the OPNsense MVC layout (<OPNsense><Firewall><Alias>
	// <aliases><alias uuid> with <content>/<description>/<enabled>).
	var aliasNodes []*bsNode
	aliasNodes = append(aliasNodes, tree.at("aliases").kids("alias")...)
	aliasNodes = append(aliasNodes, tree.at("OPNsense", "Firewall", "Alias", "aliases").kids("alias")...)
	// Address aliases can list other aliases by name (nested aliases, in any
	// order): such entries become group members that resolve lazily.
	nestable := map[string]bool{}
	for _, a := range aliasNodes {
		if v := a.val("enabled"); v == "0" || strings.EqualFold(v, "no") {
			continue
		}
		switch strings.ToLower(a.val("type")) {
		case "port", "ports", "urltable", "urltable_ports", "url":
			continue
		}
		if n := a.val("name"); n != "" {
			nestable[n] = true
		}
	}
	for _, a := range aliasNodes {
		name := a.val("name")
		if name == "" {
			continue
		}
		if v := a.val("enabled"); v == "0" || strings.EqualFold(v, "no") {
			continue // disabled alias
		}
		typ := strings.ToLower(a.val("type"))
		raw := a.val("address")
		if raw == "" {
			raw = a.val("content") // OPNsense MVC spelling (newline-separated)
		}
		descr := a.val("descr")
		if descr == "" {
			descr = a.val("description")
		}
		entries := bsAddrFields(raw)
		switch typ {
		case "port", "ports":
			o.portAliases[name] = bsPortFields(raw)
		case "urltable", "urltable_ports", "url", "geoip", "asn", "bgpasn", "external", "mac", "dynipv6host":
			o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: "dynamic",
				Values: []string{"Dynamic (" + typ + ")"}, Comment: ptrStr(descr)})
		default: // host | network | anything else: address entries
			isRef := func(e string) bool {
				_, isNet := toNet(e)
				return !isNet && e != name && nestable[e]
			}
			if len(entries) == 1 && !isRef(entries[0]) {
				o.setAddr(name, bsAddrEntry(name, entries[0], descr))
			} else {
				g := &addrDesc{Name: name, Kind: "group", Type: "group", Members: []string{}, Comment: ptrStr(descr)}
				for _, e := range entries {
					if isRef(e) {
						if !slices.Contains(g.Members, e) {
							g.Members = append(g.Members, e)
						}
						continue
					}
					member := name + "/" + e
					o.setAddr(member, bsAddrEntry(member, e, ""))
					if !slices.Contains(g.Members, member) {
						g.Members = append(g.Members, member)
					}
				}
				o.setAddr(name, g)
			}
		}
	}

	o.setAddr("all", &addrDesc{Name: "all", Kind: "builtin", Type: "any",
		Values: []string{"0.0.0.0/0 (any)"}, Nets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
	return o
}

// bsAddrEntry describes one alias address entry (host IP, CIDR, or FQDN).
func bsAddrEntry(name, entry, comment string) *addrDesc {
	if net, ok := toNet(entry); ok {
		val := net.String()
		if net.Bits() == net.Addr().BitLen() {
			val += " (host)"
		}
		var nets []netip.Prefix
		if net.Bits() != 0 {
			nets = []netip.Prefix{net}
		}
		b := net.Bits() > 0 && net.Bits() < net.Addr().BitLen()
		return &addrDesc{Name: name, Kind: "address", Type: "ipmask", Values: []string{val},
			Nets: nets, IsNetwork: &b, Comment: ptrStr(comment)}
	}
	// a bare single-label word (no dot, no colon) is a reference to an alias,
	// not a host name: it only gets here when no such alias exists
	if bsAliasRefRe.MatchString(entry) {
		return &addrDesc{Name: name, Kind: "unknown", Type: "unknown",
			Values: []string{"Alias " + entry + " is not defined in the export"}, Comment: ptrStr(comment)}
	}
	return &addrDesc{Name: name, Kind: "address", Type: "fqdn", Values: []string{entry}, Comment: ptrStr(comment)}
}

var bsAliasRefRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// freeze stops describeAddress from registering literals lazily. The built
// context is cached and shared between requests, so it must be read-only.
func (o *bsObjects) freeze() { o.frozen = true }

// lazySet registers a lazily described literal during the build only.
func (o *bsObjects) lazySet(name string, d *addrDesc) {
	if !o.frozen {
		o.setAddr(name, d)
	}
}

func (o *bsObjects) setAddr(name string, d *addrDesc) {
	if _, ok := o.addr[name]; !ok {
		o.order = append(o.order, name)
	}
	o.addr[name] = d
}

func (o *bsObjects) DescribeAddress(name string) any { return o.describeAddress(name) }

func (o *bsObjects) describeAddress(name string) *addrDesc {
	if d, ok := o.addr[name]; ok {
		return d
	}
	// "<iface>-subnet" referenced in a rule for an interface without an
	// address in the export (or a disabled interface)
	if strings.HasSuffix(name, "-subnet") {
		iface := strings.TrimSuffix(name, "-subnet")
		d := &addrDesc{Name: name, Kind: "address", Type: "interface-subnet",
			Values:    []string{fmt.Sprintf("interface subnet of %s (no address in export)", iface)},
			Interface: ptrStr(iface), Comment: ptrStr("")}
		o.lazySet(name, d)
		return d
	}
	if iface, ok := strings.CutSuffix(name, "-address"); ok && slices.Contains(o.ifaceNames, iface) {
		d := &addrDesc{Name: name, Kind: "address", Type: "interface-address",
			Values:    []string{fmt.Sprintf("address of interface %s (no address in export)", iface)},
			Interface: ptrStr(iface), Comment: ptrStr("")}
		o.lazySet(name, d)
		return d
	}
	// literal CIDR used directly in a rule but not registered yet
	if net, ok := toNet(name); ok {
		val := net.String()
		if net.Bits() == net.Addr().BitLen() {
			val += " (host)"
		}
		var nets []netip.Prefix
		if net.Bits() != 0 {
			nets = []netip.Prefix{net}
		}
		d := &addrDesc{Name: name, Kind: "address", Type: "ipmask", Values: []string{val},
			Nets: nets, Comment: ptrStr("")}
		o.lazySet(name, d)
		return d
	}
	return &addrDesc{Name: name, Kind: "unknown", Type: "unknown",
		Values: []string{"Not contained in the export (e.g. an alias of another type)"}}
}

func (o *bsObjects) Resolve(name string) []fwanalysis.Resolved {
	return o.resolve(name, map[string]bool{})
}

func (o *bsObjects) resolve(name string, seen map[string]bool) []fwanalysis.Resolved {
	if seen[name] {
		return nil
	}
	seen[name] = true
	d := o.describeAddress(name)
	if d.Kind == "group" {
		var out []fwanalysis.Resolved
		for _, m := range d.Members {
			out = append(out, o.resolve(m, seen)...)
		}
		return out
	}
	return []fwanalysis.Resolved{{Name: name, Data: d}}
}

func (o *bsObjects) Nets(name string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range o.Resolve(name) {
		if d, ok := r.Data.(*addrDesc); ok {
			out = append(out, d.Nets...)
		}
	}
	return out
}

// ---- services ---------------------------------------------------------------

// registerService synthesizes the service name + atoms from a filter rule's
// protocol and destination port (literal list or ports-alias), like MT's
// serviceName but with atoms computed eagerly (a ports alias needs the rule's
// protocol to become atoms).
func (o *bsObjects) registerService(proto, ports, icmptypes string) string {
	proto = strings.ToLower(strings.TrimSpace(proto))
	ports = strings.TrimSpace(ports)
	switch {
	case ports == "" && (proto == "" || proto == "any"):
		return o.setSvc("ALL", []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}})
	case proto == "icmp" || proto == "icmpv6":
		p := proto
		var atoms []fwanalysis.Atom
		if icmptypes == "" || strings.EqualFold(icmptypes, "any") {
			atoms = []fwanalysis.Atom{{Proto: p, Lo: 0, Hi: 255}}
		} else {
			for _, t := range bsSplitList(icmptypes) {
				v, err := strconv.Atoi(t)
				if err != nil {
					continue
				}
				atoms = append(atoms, fwanalysis.Atom{Proto: p, Lo: v, Hi: v})
			}
			if len(atoms) == 0 {
				atoms = []fwanalysis.Atom{{Proto: p, Lo: 0, Hi: 255}}
			}
		}
		return o.setSvc(strings.ToUpper(p), atoms)
	case isDigit(proto):
		n, _ := strconv.Atoi(proto)
		if n == 0 {
			return o.setSvc("ALL", []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}})
		}
		return o.setSvc("IP proto "+proto, []fwanalysis.Atom{{Proto: "ip", Lo: n, Hi: n}})
	}

	protos := bsSplitProto(proto)
	if ports != "" {
		if pa, ok := o.portAliases[ports]; ok {
			// ports alias: atoms = alias ports × rule protocol(s)
			return o.mergeSvc(ports, bsPortAtoms(protos, pa))
		}
		name := strings.ToUpper(proto) + " " + ports
		atoms := bsPortAtoms(protos, bsPortFields(ports))
		if len(atoms) == 0 {
			// not a number or range and no such alias: say so instead of an empty service
			name = fmt.Sprintf("%s (port alias %s not defined or disabled)", strings.ToUpper(proto), ports)
		}
		return o.setSvc(name, atoms)
	}
	// protocol without ports
	if len(protos) == 0 {
		return o.setSvc("ALL", []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}})
	}
	var atoms []fwanalysis.Atom
	for _, p := range protos {
		atoms = append(atoms, fwanalysis.Atom{Proto: p, Lo: 0, Hi: 65535})
	}
	return o.setSvc(strings.ToUpper(proto), atoms)
}

// bsAddrFields splits an alias address/content list on whitespace (incl.
// newlines, OPNsense MVC <content>) and commas.
func bsAddrFields(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// bsPortFields splits a port list on whitespace and commas ("80, 443" / "80 443").
func bsPortFields(s string) []string { return bsAddrFields(s) }

// bsSplitProto splits "tcp/udp" (or comma lists) into proto names.
func bsSplitProto(proto string) []string {
	proto = strings.TrimSpace(proto)
	if proto == "" || proto == "any" {
		return nil
	}
	var out []string
	for _, p := range strings.FieldsFunc(proto, func(r rune) bool { return r == '/' || r == ',' || r == ' ' }) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// bsPortAtoms builds (proto × port-spec) atoms; port specs are "80" or ranges
// "80:90" / "80-90".
func bsPortAtoms(protos []string, ports []string) []fwanalysis.Atom {
	if len(protos) == 0 {
		protos = []string{"tcp", "udp"} // port without protocol: assume tcp/udp
	}
	var atoms []fwanalysis.Atom
	for _, p := range protos {
		for _, spec := range ports {
			lo, hi := spec, spec
			if i := strings.IndexAny(spec, ":-"); i >= 0 {
				lo, hi = spec[:i], spec[i+1:]
			}
			l, err1 := strconv.Atoi(lo)
			h, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil {
				continue
			}
			atoms = append(atoms, fwanalysis.Atom{Proto: p, Lo: l, Hi: h})
		}
	}
	return atoms
}

func (o *bsObjects) setSvc(name string, atoms []fwanalysis.Atom) string {
	if _, ok := o.svc[name]; !ok {
		o.svc[name] = &bsSvc{atoms: atoms}
		o.svcO = append(o.svcO, name)
	}
	return name
}

func (o *bsObjects) mergeSvc(name string, atoms []fwanalysis.Atom) string {
	if s, ok := o.svc[name]; ok {
		for _, a := range atoms {
			if !slices.Contains(s.atoms, a) {
				s.atoms = append(s.atoms, a)
			}
		}
		return name
	}
	return o.setSvc(name, atoms)
}

func (o *bsObjects) ServiceAtoms(name string) ([]fwanalysis.Atom, bool) {
	if name == "ALL" {
		return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
	}
	if s, ok := o.svc[name]; ok {
		return s.atoms, true
	}
	// fall back to parsing synthesized names (defensive; registerService
	// already stored atoms)
	if m := mtSvcPortRE.FindStringSubmatch(name); m != nil {
		return bsPortAtoms([]string{strings.ToLower(m[1])}, bsSplitList(m[2])), true
	}
	if m := mtSvcIPRE.FindStringSubmatch(name); m != nil {
		n, _ := strconv.Atoi(m[1])
		if n == 0 {
			return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
		}
		return []fwanalysis.Atom{{Proto: "ip", Lo: n, Hi: n}}, true
	}
	switch strings.ToLower(name) {
	case "icmp", "icmpv6":
		return []fwanalysis.Atom{{Proto: strings.ToLower(name), Lo: 0, Hi: 255}}, true
	case "tcp", "udp", "sctp":
		return []fwanalysis.Atom{{Proto: strings.ToLower(name), Lo: 0, Hi: 65535}}, true
	}
	return nil, false
}

func (o *bsObjects) DescribeService(name string) model.Service { return o.describeService(name) }

func (o *bsObjects) describeService(name string) model.Service {
	if name == "ALL" {
		return model.Service{Name: name, Kind: "service", Values: []string{"Any protocol / any port"}, Category: ptrStr("")}
	}
	atoms, ok := o.ServiceAtoms(name)
	if !ok {
		return model.Service{Name: name, Kind: "unknown", Values: []string{"Not contained in the export"}}
	}
	return model.Service{Name: name, Kind: "service", Values: []string{fwanalysis.AtomsText(atoms)}, Category: ptrStr("")}
}

func (o *bsObjects) Addr() fwanalysis.AddrCatalog {
	m := map[string]model.Address{}
	for _, n := range o.order {
		m[n] = o.addr[n].toModel()
	}
	return fwanalysis.AddrCatalog{Order: o.order, M: m}
}

// bsRuleAddr normalizes a filter rule's <source>/<destination> block into
// address names: "any"/absent → "all", <network> or "x net" → "<iface>-subnet",
// "(self)" → the (self) group, alias or literal otherwise.
func bsRuleAddr(n *bsNode, o *bsObjects) []string {
	if n == nil {
		return []string{"all"}
	}
	if n.has("any") {
		return []string{"all"}
	}
	if nw := n.val("network"); nw != "" {
		return []string{bsNetworkRef(nw, o)}
	}
	var out []string
	for _, a := range n.kids("address") {
		v := strings.TrimSpace(a.Text)
		switch {
		case v == "" || strings.EqualFold(v, "any"):
			out = append(out, "all")
		case v == "(self)":
			o.describeAddress("(self)")
			out = append(out, "(self)")
		case strings.HasSuffix(v, " net"):
			out = append(out, bsNetworkRef(strings.TrimSuffix(v, " net"), o))
		default:
			o.describeAddress(v) // register alias/literal
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return []string{"all"}
	}
	return out
}

// bsFlatAddr maps an OPNsense MVC flat address field (source_net /
// destination_net) to address names: "any" → all, an interface name or
// "x net" → "<iface>-subnet", "(self)" → the (self) group, else alias/CIDR.
func bsFlatAddr(v string, o *bsObjects, ifaceSet map[string]bool) []string {
	v = strings.TrimSpace(v)
	switch {
	case v == "" || strings.EqualFold(v, "any"):
		return []string{"all"}
	case v == "(self)":
		o.describeAddress("(self)")
		return []string{"(self)"}
	case strings.HasSuffix(v, " net"):
		return []string{bsNetworkRef(strings.TrimSuffix(v, " net"), o)}
	case ifaceSet[v]:
		name := v + "-subnet"
		o.describeAddress(name)
		return []string{name}
	default:
		o.describeAddress(v)
		return []string{v}
	}
}

// bsNetworkRef maps a <network> reference (interface name, CIDR, "(self)")
// to an address name.
func bsNetworkRef(nw string, o *bsObjects) string {
	switch {
	case nw == "(self)" || strings.EqualFold(nw, "any"):
		o.describeAddress("(self)")
		if nw == "(self)" {
			return "(self)"
		}
		return "all"
	}
	if _, ok := toNet(nw); ok {
		o.describeAddress(nw)
		return nw
	}
	if base, ok := strings.CutSuffix(nw, "ip"); ok && base != "" && !slices.Contains(o.ifaceNames, nw) && slices.Contains(o.ifaceNames, base) {
		name := base + "-address"
		o.describeAddress(name)
		return name
	}
	name := nw + "-subnet"
	o.describeAddress(name)
	return name
}

// bsIPv6ModeInfo describes how an interface gets its IPv6 configuration when
// it is not a static address (DHCPv6, SLAAC, "track interface"): the export then
// holds no prefix for it. It returns the zone info lines and, for a tracked
// interface, the interface whose prefix it tracks.
func bsIPv6ModeInfo(c *bsNode) (lines []string, tracked string) {
	mode := c.val("ipaddrv6")
	if mode == "" {
		return nil, ""
	}
	if _, err := netip.ParseAddr(mode); err == nil {
		return nil, "" // a static address: already a subnet
	}
	switch mode {
	case "dhcp6":
		s := "IPv6 address by DHCPv6"
		// the delegation size is stored as the number of bits taken off a /64 (8 = /56)
		if n, err := strconv.Atoi(c.val("dhcp6-ia-pd-len")); err == nil && n >= 0 && n <= 16 {
			s += fmt.Sprintf(", requests a /%d prefix", 64-n)
		}
		lines = append(lines, s)
	case "slaac":
		lines = append(lines, "IPv6 address by SLAAC")
	case "track6":
		tracked = c.val("track6-interface")
		id := c.val("track6-prefix-id")
		if id == "" {
			id = "0"
		}
		if tracked == "" {
			tracked = "an unnamed interface"
		}
		lines = append(lines, fmt.Sprintf("IPv6 prefix tracked from interface %s (prefix id %s): the subnet is delegated and not in the export", tracked, id))
	default:
		lines = append(lines, "IPv6 address mode "+mode)
	}
	return lines, tracked
}
