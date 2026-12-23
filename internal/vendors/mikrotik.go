package vendors

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// MikroTik (RouterOS /export) vendor parser — port of vendors/mikrotik.py.

const mikrotikVendor = "mikrotik"

var actionMap = map[string]string{"accept": "accept", "pass": "accept", "drop": "deny",
	"reject": "deny", "tarpit": "deny"}

func init() { Register(mikrotikVendor, "MikroTik (RouterOS)", mikrotikVendorImpl{}) }

type mikrotikVendorImpl struct{}

func (mikrotikVendorImpl) Sniff(text string) bool {
	hits := 0
	for i, line := range strings.Split(text, "\n") {
		if i >= 2000 {
			break
		}
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "/") && mtSectionLineRE.MatchString(s) {
			hits++
		}
		if hits >= 3 {
			return true
		}
	}
	return false
}

func (mikrotikVendorImpl) Build(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error) {
	return mtBuild(configFiles, countersFile)
}

// mtEndpointAddrs reads an IPsec endpoint ("203.0.113.20/32", "203.0.113.20",
// or a comma list) as IP addresses. Subnets and hostnames are not concrete
// endpoints (dynamic or dial-in peers) and yield nothing: unknown to the tunnel
// matching.
func mtEndpointAddrs(s string) []netip.Addr {
	var out []netip.Addr
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if p, err := netip.ParsePrefix(f); err == nil {
			if p.Bits() == p.Addr().BitLen() {
				out = append(out, p.Addr().Unmap())
			}
			continue
		}
		if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func toNet(cidr string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(cidr); err == nil {
		return p.Masked(), true
	}
	// bare IP: Python ip_network("10.0.30.50", strict=False) -> /32 host
	if a, err := netip.ParseAddr(cidr); err == nil {
		if a.Is4() {
			return netip.PrefixFrom(a.Unmap(), 32), true
		}
		return netip.PrefixFrom(a, 128), true
	}
	return netip.Prefix{}, false
}

// ---- MTObjects ---------------------------------------------------------------

type mtObjects struct {
	frozen bool
	tree   *mtNode
	order  []string
	addr   map[string]*addrDesc
	svc    map[string]map[string]string // service name -> first rule fragment
	svcO   []string
	// poolNotes are warnings about /ipv6 address entries taken from a pool whose prefix is not in
	// the export (DHCPv6 prefix delegation)
	poolNotes []string
}

func newMtObjects(tree *mtNode) *mtObjects {
	o := &mtObjects{tree: tree, addr: map[string]*addrDesc{}, svc: map[string]map[string]string{}}

	// interface subnets: /ip address
	addrEntries := append(slices.Clone(mtSec(tree, "ip", "address").Entries), mtSec(tree, "ipv6", "address").Entries...)
	for _, e := range addrEntries {
		if e["disabled"] == "yes" || e["from-pool"] != "" { // from-pool: handled below
			continue
		}
		net, ok := toNet(e["address"])
		if !ok || net.Addr().IsLinkLocalUnicast() {
			continue
		}
		iface := e["interface"]
		name := iface + "-subnet"
		if iface == "" {
			name = net.String()
		} else if _, taken := o.addr[name]; taken {
			// a further address on the same interface: keep the first under the
			// plain name and give the others their own, instead of overwriting it
			name = iface + "-subnet-" + net.String()
		}
		typ := "interface-subnet"
		if iface == "" {
			typ = "ipmask"
		}
		val := net.String()
		if iface != "" {
			val += fmt.Sprintf(" (subnet of interface %s)", iface)
		}
		var nets []netip.Prefix
		if net.Bits() != 0 {
			nets = []netip.Prefix{net}
		}
		o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: typ,
			Values: []string{val}, Nets: nets, Interface: ptrStr(iface), Comment: ptrStr(e["comment"])})
	}

	// from-pool addresses (DHCPv6 prefix delegation): the export names the pool, not the address.
	// A pool with a prefix in the export gives the interface that prefix as its subnet (the
	// interface address is a sub-prefix of it); a pool filled by a DHCPv6 client has no prefix in
	// the export, so the interface subnet is unknown and a warning says so.
	pools := map[string]netip.Prefix{}
	for _, e := range mtSec(tree, "ipv6", "pool").Entries {
		if p, err := netip.ParsePrefix(e["prefix"]); err == nil && e["name"] != "" && e["disabled"] != "yes" {
			pools[e["name"]] = p.Masked()
		}
	}
	clientOf := map[string]string{} // pool name -> interface of the DHCPv6 client that fills it
	for _, e := range mtSec(tree, "ipv6", "dhcp-client").Entries {
		if e["pool-name"] != "" && e["disabled"] != "yes" {
			clientOf[e["pool-name"]] = e["interface"]
		}
	}
	for _, e := range addrEntries {
		pool, iface := e["from-pool"], e["interface"]
		if pool == "" || e["disabled"] == "yes" {
			continue
		}
		pfx, known := pools[pool]
		if !known {
			if c, ok := clientOf[pool]; ok {
				o.poolNotes = append(o.poolNotes, fmt.Sprintf("Interface %s takes its IPv6 address from pool %q, which is filled at runtime by a DHCPv6 prefix delegation on %s: the export names no prefix, so the IPv6 subnet of %s is unknown.", iface, pool, c, iface))
			} else {
				o.poolNotes = append(o.poolNotes, fmt.Sprintf("Interface %s takes its IPv6 address from pool %q, which is not defined in the export, so the IPv6 subnet of %s is unknown.", iface, pool, iface))
			}
			continue
		}
		name := iface + "-subnet"
		if _, taken := o.addr[name]; taken {
			name = iface + "-subnet-pool-" + pool
		}
		o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: "interface-subnet",
			Values: []string{fmt.Sprintf("%s (pool %s: the address of interface %s is taken from this prefix)", pfx, pool, iface)},
			Nets:   []netip.Prefix{pfx}, Interface: ptrStr(iface), Comment: ptrStr(e["comment"])})
	}

	// address lists: list name = group, "list/address" = member
	// the IPv4 and IPv6 lists of one name form one group (a rule only reads its own family)
	listEntries := append(slices.Clone(mtSec(tree, "ip", "firewall", "address-list").Entries), mtSec(tree, "ipv6", "firewall", "address-list").Entries...)
	for _, e := range listEntries {
		if e["dynamic"] == "yes" || e["disabled"] == "yes" {
			continue
		}
		lst, a := e["list"], e["address"]
		member := a
		if lst != "" {
			member = lst + "/" + a
		}
		if net, ok := toNet(a); ok {
			val := net.String()
			if net.Bits() == net.Addr().BitLen() {
				val += " (host)"
			}
			var nets []netip.Prefix
			if net.Bits() != 0 {
				nets = []netip.Prefix{net}
			}
			o.setAddr(member, &addrDesc{Name: member, Kind: "address", Type: "ipmask",
				Values: []string{val}, Nets: nets, Comment: ptrStr(e["comment"])})
		} else if rn, ok := mtRangeNets(a); ok {
			o.setAddr(member, &addrDesc{Name: member, Kind: "address", Type: "iprange",
				Values: []string{a}, Nets: rn, Comment: ptrStr(e["comment"])})
		} else {
			o.setAddr(member, &addrDesc{Name: member, Kind: "address", Type: "fqdn",
				Values: []string{a}, Comment: ptrStr(e["comment"])})
		}
		g, ok := o.addr[lst]
		if !ok {
			g = &addrDesc{Name: lst, Kind: "group", Type: "group", Members: []string{}, Comment: ptrStr("address-list")}
			o.setAddr(lst, g)
		}
		if !slices.Contains(g.Members, member) {
			g.Members = append(g.Members, member)
		}
	}

	// pools: /ip pool
	for _, e := range mtSec(tree, "ip", "pool").Entries {
		name := e["name"]
		var nets []netip.Prefix
		for _, part := range mtSplitList(e["ranges"]) {
			lo, hi, _ := strings.Cut(part, "-")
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
		v := e["ranges"]
		if v == "" {
			v = "?"
		}
		o.setAddr(name, &addrDesc{Name: name, Kind: "ippool", Type: "ippool",
			Values: []string{v}, Nets: nets, Comment: ptrStr(e["comment"])})
	}

	o.setAddr("all", &addrDesc{Name: "all", Kind: "builtin", Type: "any",
		Values: []string{"0.0.0.0/0 (any)"}, Nets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
	return o
}

// freeze stops describeAddress from registering literals lazily. The built
// context is cached and shared between requests, so it must be read-only.
func (o *mtObjects) freeze() { o.frozen = true }

// lazySet registers a lazily described literal during the build only.
func (o *mtObjects) lazySet(name string, d *addrDesc) {
	if !o.frozen {
		o.setAddr(name, d)
	}
}

func (o *mtObjects) setAddr(name string, d *addrDesc) {
	if _, ok := o.addr[name]; !ok {
		o.order = append(o.order, name)
	}
	o.addr[name] = d
}

func (o *mtObjects) DescribeAddress(name string) any { return o.describeAddress(name) }

func (o *mtObjects) describeAddress(name string) *addrDesc {
	if d, ok := o.addr[name]; ok {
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
		d := &addrDesc{Name: name, Kind: "address", Type: "ipmask", Values: []string{val}, Nets: nets, Comment: ptrStr("")}
		o.lazySet(name, d)
		return d
	}
	// literal range used directly in a rule (10.0.0.1-10.0.0.50)
	if rn, ok := mtRangeNets(name); ok {
		d := &addrDesc{Name: name, Kind: "address", Type: "iprange", Values: []string{name}, Nets: rn, Comment: ptrStr("")}
		o.lazySet(name, d)
		return d
	}
	return &addrDesc{Name: name, Kind: "unknown", Type: "unknown", Values: []string{"Not contained in the export"}}
}

// mtRangeNets parses "a.b.c.d-e.f.g.h" into covering prefixes.
func mtRangeNets(s string) ([]netip.Prefix, bool) {
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return nil, false
	}
	a, err1 := netip.ParseAddr(lo)
	b, err2 := netip.ParseAddr(hi)
	if err1 != nil || err2 != nil {
		return nil, false
	}
	return fwanalysis.RangeNets(a, b)
}

func (o *mtObjects) Resolve(name string) []fwanalysis.Resolved {
	return o.resolve(name, map[string]bool{})
}

func (o *mtObjects) resolve(name string, seen map[string]bool) []fwanalysis.Resolved {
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

func (o *mtObjects) Nets(name string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range o.Resolve(name) {
		if d, ok := r.Data.(*addrDesc); ok {
			out = append(out, d.Nets...)
		}
	}
	return out
}

// serviceName synthesizes the service name from protocol + dst-port.
func (o *mtObjects) serviceName(rule map[string]string) string {
	proto := strings.ToLower(rule["protocol"])
	ports := rule["dst-port"]
	if proto == "" && ports == "" {
		return "ALL"
	}
	if proto == "icmp" {
		return "ICMP"
	}
	if proto == "icmpv6" || proto == "ipv6-icmp" {
		return "ICMPV6"
	}
	if slices.Contains([]string{"tcp", "udp", "sctp"}, proto) && ports != "" {
		return strings.ToUpper(proto) + " " + ports
	}
	if proto != "" && ports == "" {
		if isDigit(proto) {
			return "IP proto " + proto
		}
		return strings.ToUpper(proto)
	}
	if proto != "" {
		return "IP proto " + proto
	}
	return "ALL"
}

func isDigit(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (o *mtObjects) registerService(name string, rule map[string]string) {
	if _, ok := o.svc[name]; !ok {
		o.svc[name] = rule
		o.svcO = append(o.svcO, name)
	}
}

var (
	mtSvcPortRE = regexp.MustCompile(`^(TCP|UDP|SCTP) (.+)$`)
	mtSvcIPRE   = regexp.MustCompile(`^IP proto (\d+)$`)
)

func (o *mtObjects) ServiceAtoms(name string) ([]fwanalysis.Atom, bool) {
	return o.serviceAtoms(name, map[string]bool{})
}

func (o *mtObjects) serviceAtoms(name string, seen map[string]bool) ([]fwanalysis.Atom, bool) {
	if seen[name] {
		return []fwanalysis.Atom{}, true
	}
	seen[name] = true
	if name == "ALL" {
		return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
	}
	if name == "ICMP" || name == "ICMPV6" {
		return []fwanalysis.Atom{{Proto: "icmp", Lo: 0, Hi: 255}}, true
	}
	if m := mtSvcPortRE.FindStringSubmatch(name); m != nil {
		proto := strings.ToLower(m[1])
		var atoms []fwanalysis.Atom
		for _, p := range mtSplitList(m[2]) {
			lo, hi, _ := strings.Cut(p, "-")
			if hi == "" {
				hi = lo
			}
			l, err1 := strconv.Atoi(lo)
			h, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil {
				return nil, false
			}
			atoms = append(atoms, fwanalysis.Atom{Proto: proto, Lo: l, Hi: h})
		}
		return atoms, true
	}
	if m := mtSvcIPRE.FindStringSubmatch(name); m != nil {
		n, _ := strconv.Atoi(m[1])
		if n == 0 {
			return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
		}
		return []fwanalysis.Atom{{Proto: "ip", Lo: n, Hi: n}}, true
	}
	proto := strings.ToLower(name)
	if slices.Contains([]string{"tcp", "udp", "sctp"}, proto) {
		return []fwanalysis.Atom{{Proto: proto, Lo: 0, Hi: 65535}}, true
	}
	if isDigit(proto) {
		n, _ := strconv.Atoi(proto)
		if n == 0 {
			return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
		}
		return []fwanalysis.Atom{{Proto: "ip", Lo: n, Hi: n}}, true
	}
	return nil, false
}

func (o *mtObjects) DescribeService(name string) model.Service { return o.describeService(name) }

func (o *mtObjects) describeService(name string) model.Service {
	if name == "ALL" {
		return model.Service{Name: name, Kind: "service", Values: []string{"Any protocol / any port"}, Category: ptrStr("")}
	}
	atoms, ok := o.serviceAtoms(name, map[string]bool{})
	if !ok {
		return model.Service{Name: name, Kind: "unknown", Values: []string{"Not contained in the export"}}
	}
	var order []string
	by := map[string][]string{}
	for _, a := range atoms {
		label := strings.ToUpper(a.Proto)
		switch a.Proto {
		case "icmp":
			label = "ICMP type"
		case "ip":
			label = "IP protocol"
		}
		v := strconv.Itoa(a.Lo)
		if a.Lo != a.Hi {
			v = fmt.Sprintf("%d-%d", a.Lo, a.Hi)
		}
		if _, ok := by[label]; !ok {
			order = append(order, label)
		}
		by[label] = append(by[label], v)
	}
	var parts []string
	for _, l := range order {
		parts = append(parts, l+" "+strings.Join(by[l], ", "))
	}
	return model.Service{Name: name, Kind: "service", Values: parts, Category: ptrStr("")}
}

func (o *mtObjects) Addr() fwanalysis.AddrCatalog {
	m := map[string]model.Address{}
	for _, n := range o.order {
		m[n] = o.addr[n].toModel()
	}
	return fwanalysis.AddrCatalog{Order: o.order, M: m}
}

// ---- counters ----------------------------------------------------------------

func mtMatchCounters(policies []model.Policy, rows []map[string]any, warnings *[]string) {
	if len(rows) < len(policies) {
		*warnings = append(*warnings, fmt.Sprintf("The counter file has %d rows but the config has %d filter rules, so it does not belong to this config and no counters are shown.", len(rows), len(policies)))
		return
	}
	byComment := map[string]map[string]any{}
	for _, r := range rows {
		if c, _ := r["comment"].(string); c != "" {
			byComment[c] = r
		}
	}
	allNamed := true
	for i := range policies {
		if policies[i].Name == "" {
			allNamed = false
		}
	}
	if len(byComment) == len(rows) && allNamed {
		for i := range policies {
			if r, ok := byComment[policies[i].Name]; ok {
				attachBytes(&policies[i], r)
			}
		}
		return
	}
	var mism []string
	for i := range policies {
		if i >= len(rows) {
			break
		}
		action, _ := rows[i]["action"].(string)
		if actionMap[strings.ToLower(action)] != policies[i].Action {
			mism = append(mism, policies[i].ID)
		}
	}
	if len(mism) > 0 {
		*warnings = append(*warnings, fmt.Sprintf("The counter file does not match this config: its rows do not follow the order of the rules (first differences at rule IDs %s), so no counters are shown.", strings.Join(mism[:min(5, len(mism))], ", ")))
		return
	}
	for i := range policies {
		if i < len(rows) {
			attachBytes(&policies[i], rows[i])
		}
	}
}

func attachBytes(p *model.Policy, r map[string]any) {
	b, ok := r["bytes"]
	if !ok {
		b = r["Bytes"]
	}
	p.Bytes = &model.Maybe{Val: b}
	if bn := fwanalysis.ParseBytes(fmt.Sprintf("%v", b)); bn != nil {
		p.BytesNum = &model.Maybe{Val: *bn}
	} else {
		p.BytesNum = &model.Maybe{}
	}
}
