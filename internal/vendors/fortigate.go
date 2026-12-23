package vendors

import (
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// FortiGate (FortiOS) vendor parser — port of vendors/fortigate.py.

const fortigateVendor = "fortigate"

func init() { Register(fortigateVendor, "Fortinet FortiGate (FortiOS)", fortigateVendorImpl{}) }

type fortigateVendorImpl struct{}

func (fortigateVendorImpl) Sniff(text string) bool {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if n >= 2000 {
			break
		}
		n++
		s := strings.TrimSpace(line)
		if fgPromptRE.MatchString(s) || strings.HasPrefix(s, "config ") {
			return true
		}
	}
	return false
}

func (fortigateVendorImpl) Build(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error) {
	return fgBuild(configFiles, countersFile)
}

// ---- address descriptions -------------------------------------------------

type addrDesc struct {
	Name      string
	Kind      string
	Type      string
	Values    []string
	Comment   *string // nil = key omitted in JSON (builtin/unknown/vip/pool)
	Interface *string
	Nets      []netip.Prefix
	IsNetwork *bool
	Members   []string
}

func (d *addrDesc) toModel() model.Address {
	return model.Address{
		Name:      d.Name,
		Kind:      d.Kind,
		Type:      d.Type,
		Values:    d.Values,
		Comment:   d.Comment,
		Interface: d.Interface,
		IsNetwork: d.IsNetwork,
		Members:   d.Members,
	}
}

// fgInvalidPrefix starts the display value of an address object whose
// definition could not be read; fgObjects.problems turns them into warnings.
const fgInvalidPrefix = "invalid: "

// problems lists address objects that could not be interpreted.
func (o *fgObjects) problems() []string {
	var out []string
	for _, n := range slices.Concat(o.addrO, o.addr6O) {
		d := o.describeAddress(n)
		for _, v := range d.Values {
			if strings.HasPrefix(v, fgInvalidPrefix) {
				out = append(out, fmt.Sprintf("address object %q ignored: %s", n, strings.TrimPrefix(v, fgInvalidPrefix)))
				break
			}
		}
	}
	return out
}

func u32(a netip.Addr) uint32 {
	b := a.Unmap().As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// parseFortiCIDR parses "ip/mask" where mask may be a dotted netmask
// (Python's ipaddress accepts both).
func parseFortiCIDR(ip, mask string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(ip + "/" + mask); err == nil {
		return p.Masked(), true
	}
	a, err1 := netip.ParseAddr(ip)
	m, err2 := netip.ParseAddr(mask)
	if err1 != nil || err2 != nil {
		return netip.Prefix{}, false
	}
	if a.Is4() && m.Is4() {
		mv := u32(m)
		inv := ^mv
		if inv&(inv+1) == 0 { // contiguous mask (ones then zeros)
			return netip.PrefixFrom(a, bits.OnesCount32(mv)).Masked(), true
		}
		return netip.Prefix{}, false
	}
	if a.Is6() && m.Is6() && !a.Is4In6() && !m.Is4In6() {
		m6 := m.As16()
		// count leading ones
		ones := 0
		for _, b := range m6 {
			if b == 0xFF {
				ones += 8
			} else {
				ones += bits.LeadingZeros8(^b)
				break
			}
		}
		// the mask must be ones then zeros, as in the IPv4 branch
		var want [16]byte
		for i := 0; i < ones; i++ {
			want[i/8] |= 0x80 >> (i % 8)
		}
		if want != m6 {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a, ones).Masked(), true
	}
	return netip.Prefix{}, false
}

// ---- Objects ----------------------------------------------------------------

type fgObjects struct {
	addr   map[string]*fgNode
	addrO  []string
	addr6  map[string]*fgNode
	addr6O []string
	grp    map[string]*fgNode
	grpO   []string
	grp6   map[string]*fgNode
	grp6O  []string
	vip    map[string]*fgNode
	vipgrp map[string]*fgNode
	pool   map[string]*fgNode
	svc    map[string]*fgNode
	svcO   []string
	svcgrp map[string]*fgNode
}

func entryMap(n *fgNode) (map[string]*fgNode, []string) {
	m := map[string]*fgNode{}
	var order []string
	for _, e := range n.entriesInOrder() {
		m[e.Name] = e.Node
		order = append(order, e.Name)
	}
	return m, order
}

func newFgObjects(tree *fgTree) *fgObjects {
	o := &fgObjects{}
	o.addr, o.addrO = entryMap(tree.section("firewall address"))
	o.addr6, o.addr6O = entryMap(tree.section("firewall address6"))
	o.grp, o.grpO = entryMap(tree.section("firewall addrgrp"))
	o.grp6, o.grp6O = entryMap(tree.section("firewall addrgrp6"))
	o.vip, _ = entryMap(tree.section("firewall vip"))
	o.vipgrp, _ = entryMap(tree.section("firewall vipgrp"))
	o.pool, _ = entryMap(tree.section("firewall ippool"))
	pool6, _ := entryMap(tree.section("firewall ippool6"))
	for n, e := range pool6 { // same fields (startip/endip); names are unique across both tables in practice
		if _, dup := o.pool[n]; !dup {
			o.pool[n] = e
		}
	}
	o.svc, o.svcO = entryMap(tree.section("firewall service custom"))
	o.svcgrp, _ = entryMap(tree.section("firewall service group"))
	return o
}

func (o *fgObjects) DescribeAddress(name string) any { return o.describeAddress(name) }

func (o *fgObjects) describeAddress(name string) *addrDesc {
	if n, ok := o.addr[name]; ok {
		s := n.Settings
		typ := fgFirst(s, "type", "ipmask")
		d := &addrDesc{Name: name, Kind: "address", Type: typ,
			Comment:   ptrStr(fgFirst(s, "comment", "")),
			Interface: ptrStr(fgFirst(s, "interface", ""))}
		switch typ {
		case "ipmask", "interface-subnet":
			ip, mask := "0.0.0.0", "0.0.0.0"
			if v := s["subnet"]; len(v) >= 2 {
				ip, mask = v[0], v[1]
			}
			net, ok := parseFortiCIDR(ip, mask)
			if !ok {
				// never widen an unreadable subnet to "any": match nothing and say so
				d.Values = []string{fmt.Sprintf("%ssubnet %q", fgInvalidPrefix, ip+" "+mask)}
				f := false
				d.IsNetwork = &f
				return d
			}
			switch {
			case net.Bits() == 0:
				d.Values = []string{"0.0.0.0/0 (any)"}
			case net.Bits() == 32:
				d.Values = []string{ip + " (host)"}
			default:
				d.Values = []string{fmt.Sprintf("%s/%d", ip, net.Bits())}
			}
			if ip == "0.0.0.0" && net.Bits() == 32 {
				d.Nets = nil
			} else {
				d.Nets = []netip.Prefix{net}
			}
			b := net.Bits() > 0 && net.Bits() < 32
			d.IsNetwork = &b
			if typ == "interface-subnet" {
				d.Values[0] += fmt.Sprintf(" (subnet of interface %s)", *d.Interface)
			}
		case "iprange":
			a, _ := netip.ParseAddr(fgFirst(s, "start-ip", "0.0.0.0"))
			b, _ := netip.ParseAddr(fgFirst(s, "end-ip", "0.0.0.0"))
			d.Values = []string{fmt.Sprintf("%s – %s", fgFirst(s, "start-ip"), fgFirst(s, "end-ip"))}
			if a.IsValid() && b.IsValid() && a.Compare(b) > 0 {
				d.Values = append(d.Values, "(start > end – probably an anonymization artifact)")
			}
			if nets, ok := fwanalysis.RangeNets(a, b); ok {
				d.Nets = nets
			} else {
				d.Values = append(d.Values, fgInvalidPrefix+"IP range (not IPv4)")
			}
			t := true
			d.IsNetwork = &t
		case "fqdn":
			d.Values = []string{"FQDN: " + fgFirst(s, "fqdn", "")}
		case "geography":
			d.Values = []string{"Country/region: " + fgFirst(s, "country", "")}
		case "dynamic":
			d.Values = []string{"Dynamic (" + fgFirst(s, "sub-type", "sdn") + ")"}
		case "wildcard":
			d.Values = []string{strings.Join(s["wildcard"], " ")}
		default:
			d.Values = []string{typ}
		}
		return d
	}
	if n, ok := o.addr6[name]; ok {
		return describeAddress6(name, n.Settings)
	}
	if n, ok := o.grp[name]; ok {
		return o.groupDesc(name, n)
	}
	if n, ok := o.grp6[name]; ok {
		return o.groupDesc(name, n)
	}
	if n, ok := o.vipgrp[name]; ok {
		return o.groupDesc(name, n)
	}
	if n, ok := o.vip[name]; ok {
		s := n.Settings
		vals := []string{fmt.Sprintf("External %s → mapped %s",
			fgFirst(s, "extip", "?"), strings.Join(s["mappedip"], " "))}
		if fgFirst(s, "portforward") == "enable" {
			vals = append(vals, fmt.Sprintf("Port forward %s → %s",
				fgFirst(s, "extport", ""), fgFirst(s, "mappedport", "")))
		}
		var nets []netip.Prefix
		for _, m := range s["mappedip"] {
			lo, hi, _ := strings.Cut(m, "-")
			if hi == "" {
				hi = lo
			}
			a, err1 := netip.ParseAddr(lo)
			b, err2 := netip.ParseAddr(hi)
			if err1 != nil || err2 != nil {
				continue
			}
			if rn, ok := fwanalysis.RangeNets(a, b); ok {
				nets = append(nets, rn...)
			}
		}
		return &addrDesc{Name: name, Kind: "vip", Type: "vip", Values: vals, Nets: nets}
	}
	if n, ok := o.pool[name]; ok {
		s := n.Settings
		return &addrDesc{Name: name, Kind: "ippool", Type: "ippool",
			Values: []string{fmt.Sprintf("%s – %s", fgFirst(s, "startip", "?"), fgFirst(s, "endip", "?"))}}
	}
	if isn, ok := strings.CutPrefix(name, "internet-service:"); ok {
		return &addrDesc{Name: name, Kind: "builtin", Type: "internet-service",
			Values: []string{"Internet Service Database: " + isn}}
	}
	if name == "all" {
		return &addrDesc{Name: "all", Kind: "builtin", Type: "any",
			Values: []string{"0.0.0.0/0 (any)"}, Nets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	}
	return &addrDesc{Name: name, Kind: "unknown", Type: "unknown",
		Values: []string{"Not contained in the export (e.g. a VIP, IP pool or IPv6 object)"}}
}

// describeAddress6 reads a `config firewall address6` entry: the prefix (or
// range) becomes Nets, other types are only described.
func describeAddress6(name string, s map[string][]string) *addrDesc {
	typ := fgFirst(s, "type", "ipprefix")
	d := &addrDesc{Name: name, Kind: "address6", Type: typ, Comment: ptrStr(fgFirst(s, "comment", ""))}
	switch typ {
	case "ipprefix":
		pf, err := netip.ParsePrefix(fgFirst(s, "ip6", "::/0"))
		if err != nil {
			d.Values = []string{fmt.Sprintf("%sip6 %q", fgInvalidPrefix, fgFirst(s, "ip6", ""))}
			f := false
			d.IsNetwork = &f
			return d
		}
		pf = pf.Masked()
		switch {
		case pf.Bits() == 0:
			d.Values = []string{"::/0 (any)"}
		case pf.Bits() == 128:
			d.Values = []string{pf.Addr().String() + " (host)"}
		default:
			d.Values = []string{pf.String()}
		}
		d.Nets = []netip.Prefix{pf}
		b := pf.Bits() > 0 && pf.Bits() < 128
		d.IsNetwork = &b
	case "iprange":
		a, _ := netip.ParseAddr(fgFirst(s, "start-ip", "::"))
		b, _ := netip.ParseAddr(fgFirst(s, "end-ip", "::"))
		d.Values = []string{fmt.Sprintf("%s – %s", fgFirst(s, "start-ip"), fgFirst(s, "end-ip"))}
		if a.IsValid() && b.IsValid() && a.Compare(b) > 0 {
			d.Values = append(d.Values, "(start > end – probably an anonymization artifact)")
		}
		if nets, ok := fwanalysis.RangeNetsAll(a, b); ok && !a.Unmap().Is4() {
			d.Nets = nets
		} else {
			d.Values = append(d.Values, fgInvalidPrefix+"IP range (not IPv6)")
		}
		t := true
		d.IsNetwork = &t
	case "fqdn":
		d.Values = []string{"FQDN: " + fgFirst(s, "fqdn", "")}
	case "geography":
		d.Values = []string{"Country/region: " + fgFirst(s, "country", "")}
	case "dynamic":
		d.Values = []string{"Dynamic (" + fgFirst(s, "sub-type", "sdn") + ")"}
	default:
		d.Values = []string{typ}
	}
	return d
}

func (o *fgObjects) groupDesc(name string, n *fgNode) *addrDesc {
	g := n.Settings
	return &addrDesc{Name: name, Kind: "group", Type: "group",
		Members: g["member"], Comment: ptrStr(fgFirst(g, "comment", ""))}
}

func (o *fgObjects) Resolve(name string) []fwanalysis.Resolved {
	return o.resolve(name, map[string]bool{})
}

func (o *fgObjects) resolve(name string, seen map[string]bool) []fwanalysis.Resolved {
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

func (o *fgObjects) Nets(name string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range o.Resolve(name) {
		if d, ok := r.Data.(*addrDesc); ok {
			out = append(out, d.Nets...)
		}
	}
	return out
}

// ServiceAtoms: nil slice + false == unknown (Python None).
func (o *fgObjects) ServiceAtoms(name string) ([]fwanalysis.Atom, bool) {
	return o.serviceAtoms(name, map[string]bool{})
}

func (o *fgObjects) serviceAtoms(name string, seen map[string]bool) ([]fwanalysis.Atom, bool) {
	if seen[name] {
		return []fwanalysis.Atom{}, true
	}
	seen[name] = true
	if name == "ALL" { // predefined service, not in "firewall service custom" (gotcha)
		return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
	}
	if n, ok := o.svc[name]; ok {
		s := n.Settings
		proto := fgFirst(s, "protocol", "TCP/UDP/SCTP")
		switch proto {
		case "IP":
			num, _ := strconv.Atoi(fgFirst(s, "protocol-number", "0"))
			if num == 0 {
				return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
			}
			return []fwanalysis.Atom{{Proto: "ip", Lo: num, Hi: num}}, true
		case "ICMP", "ICMP6":
			t := fgFirst(s, "icmptype")
			if t != "" {
				v, _ := strconv.Atoi(t)
				return []fwanalysis.Atom{{Proto: strings.ToLower(proto), Lo: v, Hi: v}}, true
			}
			return []fwanalysis.Atom{{Proto: strings.ToLower(proto), Lo: 0, Hi: 255}}, true
		case "ALL":
			return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
		}
		var atoms []fwanalysis.Atom
		for _, key := range []struct{ k, p string }{{"tcp-portrange", "tcp"}, {"udp-portrange", "udp"}, {"sctp-portrange", "sctp"}} {
			for _, r := range s[key.k] {
				before := strings.SplitN(r, ":", 2)[0]
				lo, hi, _ := strings.Cut(before, "-")
				if hi == "" {
					hi = lo
				}
				l, err1 := strconv.Atoi(lo)
				h, err2 := strconv.Atoi(hi)
				if err1 != nil || err2 != nil {
					return nil, false
				}
				atoms = append(atoms, fwanalysis.Atom{Proto: key.p, Lo: l, Hi: h})
			}
		}
		return atoms, true
	}
	if n, ok := o.svcgrp[name]; ok {
		var out []fwanalysis.Atom
		for _, m := range n.Settings["member"] {
			a, ok := o.serviceAtoms(m, seen)
			if !ok {
				return nil, false
			}
			out = append(out, a...)
		}
		return out, true
	}
	if a, ok := fgBuiltinServices[name]; ok {
		return slices.Clone(a), true
	}
	return nil, false
}

func (o *fgObjects) DescribeService(name string) model.Service {
	return o.describeService(name)
}

func (o *fgObjects) describeService(name string) model.Service {
	if name == "internet-service" {
		return model.Service{Name: name, Kind: "service", Category: ptrStr("Internet Service"),
			Values: []string{"Defined by the Internet Service Database entry of the rule (ports not in the export)"}}
	}
	if n, ok := o.svc[name]; ok {
		s := n.Settings
		proto := fgFirst(s, "protocol", "TCP/UDP/SCTP")
		var parts []string
		switch proto {
		case "IP":
			num := fgFirst(s, "protocol-number")
			if num != "" && num != "0" {
				parts = append(parts, "IP protocol "+num)
			} else {
				parts = append(parts, "Any protocol / any port")
			}
		case "ICMP", "ICMP6":
			t := fgFirst(s, "icmptype")
			if t != "" {
				parts = append(parts, proto+" type "+t)
			} else {
				parts = append(parts, proto+" (all types)")
			}
		case "ALL":
			parts = append(parts, "Any (proxy)")
		default:
			for _, key := range []struct{ k, label string }{{"tcp-portrange", "TCP"}, {"udp-portrange", "UDP"}, {"sctp-portrange", "SCTP"}} {
				if _, ok := s[key.k]; ok {
					var ports []string
					for _, p := range s[key.k] {
						dst, src, _ := strings.Cut(p, ":")
						if src != "" {
							dst += " (src " + src + ")"
						}
						ports = append(ports, dst)
					}
					parts = append(parts, key.label+" "+strings.Join(ports, ", "))
				}
			}
		}
		if len(parts) == 0 {
			parts = []string{"?"}
		}
		return model.Service{Name: name, Kind: "service", Values: parts, Category: ptrStr(fgFirst(s, "category", ""))}
	}
	if n, ok := o.svcgrp[name]; ok {
		members := n.Settings["member"]
		return model.Service{Name: name, Kind: "group", Members: members,
			Values: []string{"Service group: " + strings.Join(members, ", ")}}
	}
	if a, ok := fgBuiltinServices[name]; ok {
		return model.Service{Name: name, Kind: "service", Category: ptrStr("Predefined"),
			Values: []string{fwanalysis.AtomsText(a) + " (predefined)"}}
	}
	return model.Service{Name: name, Kind: "unknown",
		Values: []string{"Not contained in the export (e.g. predefined or service group)"}}
}

func (o *fgObjects) Addr() fwanalysis.AddrCatalog {
	m := map[string]model.Address{}
	for _, n := range slices.Concat(o.addrO, o.addr6O) {
		m[n] = o.describeAddress(n).toModel()
	}
	return fwanalysis.AddrCatalog{Order: slices.Concat(o.addrO, o.addr6O), M: m}
}

func ptrStr(s string) *string { return &s }
func ptrBool(b bool) *bool    { return &b }

// ---- counters ---------------------------------------------------------------

// fgMatchCounters is match_counters(): returns the extra rows beyond the
// policies (used for the implicit deny), or nil when not attached.
func fgMatchCounters(policies []model.Policy, rows []map[string]any, warnings *[]string) []map[string]any {
	logMap := map[string]string{"all": "All", "utm": "UTM", "disable": "Disabled"}
	if len(rows) < len(policies) {
		*warnings = append(*warnings, fmt.Sprintf("The counter file has %d rows but the config has %d policies, so it does not belong to this config and no counters are shown.", len(rows), len(policies)))
		return nil
	}
	var mism []string
	for i := range policies {
		p, r := &policies[i], rows[i]
		action, _ := r["Action"].(string)
		log, _ := r["Log"].(string)
		svc, _ := r["Service"].(string)
		ok := strings.EqualFold(action, p.Action) &&
			strings.EqualFold(log, logMap[p.Logtraffic]) &&
			len(strings.Fields(svc)) == len(strings.Fields(strings.Join(p.Service, " ")))
		if !ok {
			mism = append(mism, p.ID)
		}
	}
	if len(mism) > 0 {
		*warnings = append(*warnings, fmt.Sprintf("The counter file does not match this config: its rows do not follow the order of the policies (first differences at policy IDs %s), so no counters are shown.", strings.Join(mism[:min(5, len(mism))], ", ")))
		return nil
	}
	for i := range policies {
		p, r := &policies[i], rows[i]
		p.Bytes = &model.Maybe{Val: r["Bytes"]}
		if bn := fwanalysis.ParseBytes(getStr(r, "Bytes", "")); bn != nil {
			p.BytesNum = &model.Maybe{Val: *bn}
		} else {
			p.BytesNum = &model.Maybe{}
		}
		p.Profiles = &model.Maybe{Val: getStr(r, "Security Profiles", "")}
		p.GuiName = getStr(r, "Name", "")
	}
	return rows[len(policies):]
}

func getStr(m map[string]any, key, def string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return def
}

// fgBuiltinServices are the predefined FortiOS services. They are not listed under
// `firewall service custom` in a `show`-style export, so without this table a rule
// using HTTPS has unknown ports and every port-based check is blind to it.
// Only services whose definition is stable across FortiOS versions are listed.
var fgBuiltinServices = map[string][]fwanalysis.Atom{
	"HTTP":       {{Proto: "tcp", Lo: 80, Hi: 80}},
	"HTTPS":      {{Proto: "tcp", Lo: 443, Hi: 443}},
	"SSH":        {{Proto: "tcp", Lo: 22, Hi: 22}},
	"TELNET":     {{Proto: "tcp", Lo: 23, Hi: 23}},
	"FTP":        {{Proto: "tcp", Lo: 21, Hi: 21}},
	"SMTP":       {{Proto: "tcp", Lo: 25, Hi: 25}},
	"SMTPS":      {{Proto: "tcp", Lo: 465, Hi: 465}},
	"POP3":       {{Proto: "tcp", Lo: 110, Hi: 110}},
	"POP3S":      {{Proto: "tcp", Lo: 995, Hi: 995}},
	"IMAP":       {{Proto: "tcp", Lo: 143, Hi: 143}},
	"IMAPS":      {{Proto: "tcp", Lo: 993, Hi: 993}},
	"DNS":        {{Proto: "tcp", Lo: 53, Hi: 53}, {Proto: "udp", Lo: 53, Hi: 53}},
	"NTP":        {{Proto: "tcp", Lo: 123, Hi: 123}, {Proto: "udp", Lo: 123, Hi: 123}},
	"SNMP":       {{Proto: "tcp", Lo: 161, Hi: 162}, {Proto: "udp", Lo: 161, Hi: 162}},
	"SYSLOG":     {{Proto: "udp", Lo: 514, Hi: 514}},
	"LDAP":       {{Proto: "tcp", Lo: 389, Hi: 389}},
	"LDAP_UDP":   {{Proto: "udp", Lo: 389, Hi: 389}},
	"MYSQL":      {{Proto: "tcp", Lo: 3306, Hi: 3306}},
	"RDP":        {{Proto: "tcp", Lo: 3389, Hi: 3389}},
	"SMB":        {{Proto: "tcp", Lo: 445, Hi: 445}},
	"TFTP":       {{Proto: "udp", Lo: 69, Hi: 69}},
	"DHCP":       {{Proto: "udp", Lo: 67, Hi: 67}},
	"IKE":        {{Proto: "udp", Lo: 500, Hi: 500}, {Proto: "udp", Lo: 4500, Hi: 4500}},
	"PING":       {{Proto: "icmp", Lo: 8, Hi: 8}},
	"ALL_TCP":    {{Proto: "tcp", Lo: 1, Hi: 65535}},
	"ALL_UDP":    {{Proto: "udp", Lo: 1, Hi: 65535}},
	"ALL_ICMP":   {{Proto: "icmp", Lo: 0, Hi: 255}},
	"GRE":        {{Proto: "ip", Lo: 47, Hi: 47}},
	"ESP":        {{Proto: "ip", Lo: 50, Hi: 50}},
	"AH":         {{Proto: "ip", Lo: 51, Hi: 51}},
	"NNTP":       {{Proto: "tcp", Lo: 119, Hi: 119}},
	"KERBEROS":   {{Proto: "tcp", Lo: 88, Hi: 88}, {Proto: "udp", Lo: 88, Hi: 88}},
	"RADIUS":     {{Proto: "udp", Lo: 1812, Hi: 1813}},
	"SQUID":      {{Proto: "tcp", Lo: 3128, Hi: 3128}},
	"MS-SQL":     {{Proto: "tcp", Lo: 1433, Hi: 1434}},
	"POSTGRESQL": {{Proto: "tcp", Lo: 5432, Hi: 5432}},
	"VNC":        {{Proto: "tcp", Lo: 5900, Hi: 5900}},
	"NFS":        {{Proto: "tcp", Lo: 111, Hi: 111}, {Proto: "tcp", Lo: 2049, Hi: 2049}, {Proto: "udp", Lo: 111, Hi: 111}, {Proto: "udp", Lo: 2049, Hi: 2049}},
}
