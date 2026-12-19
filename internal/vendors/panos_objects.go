package vendors

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// panObjects is the PAN-OS address/service catalog implementing
// fwanalysis.Objects. Addresses: <address> (ip-netmask / ip-range / fqdn /
// ip-wildcard), <address-group> (static or dynamic) and <external-list>.
// Services: <service> (tcp/udp/sctp ports), <service-group>, the predefined
// service-http / service-https, and synthesized App-ID services (see
// registerApp). Objects from <shared> are visible in every vsys; vsys-local
// objects override them by name.

type panSvc struct {
	atoms   []fwanalysis.Atom
	unknown bool     // ports cannot be derived (App-ID based)
	members []string // service-group members
	text    string   // display text for unknown / synthesized services
}

type panObjects struct {
	frozen bool
	addr   map[string]*addrDesc
	order  []string
	svc    map[string]*panSvc
	svcO   []string
}

func newPanObjects(scopes ...*bsNode) *panObjects {
	o := &panObjects{addr: map[string]*addrDesc{}, svc: map[string]*panSvc{}}

	// predefined services (the only two PAN-OS ships as objects)
	o.setSvc("service-http", &panSvc{atoms: panPortAtoms([]string{"tcp"}, "80,8080")})
	o.setSvc("service-https", &panSvc{atoms: panPortAtoms([]string{"tcp"}, "443")})

	for _, sc := range scopes {
		if sc == nil {
			continue
		}
		for _, e := range panEntries(sc, "address") {
			o.addAddressEntry(e)
		}
		for _, e := range panEntries(sc, "external-list") {
			name := panName(e)
			typ := ""
			for _, c := range e.Children { // <type><ip>…</ip></type>
				if c.Name == "type" && len(c.Children) > 0 {
					typ = c.Children[0].Name
				}
			}
			url := e.val("type", typ, "url")
			o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: "dynamic",
				Values:  []string{strings.TrimSpace("External dynamic list (" + typ + ") " + url)},
				Comment: ptrStr(e.val("description"))})
		}
		for _, e := range panEntries(sc, "address-group") {
			name := panName(e)
			if members := panMembers(e, "static"); len(members) > 0 || e.has("static") {
				o.setAddr(name, &addrDesc{Name: name, Kind: "group", Type: "group",
					Members: nzS(members), Comment: ptrStr(e.val("description"))})
			} else {
				o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: "dynamic",
					Values:  []string{"Dynamic group: " + e.val("dynamic", "filter")},
					Comment: ptrStr(e.val("description"))})
			}
		}
		for _, e := range panEntries(sc, "service") {
			name := panName(e)
			for _, proto := range []string{"tcp", "udp", "sctp"} {
				if e.has("protocol", proto) {
					o.setSvc(name, &panSvc{atoms: panPortAtoms([]string{proto}, e.val("protocol", proto, "port"))})
					break
				}
			}
			if _, ok := o.svc[name]; !ok {
				o.setSvc(name, &panSvc{unknown: true, text: "Protocol not recognized"})
			}
		}
		for _, e := range panEntries(sc, "service-group") {
			o.setSvc(panName(e), &panSvc{members: nzS(panMembers(e, "members"))})
		}
	}

	o.setAddr("all", &addrDesc{Name: "all", Kind: "builtin", Type: "any",
		Values: []string{"0.0.0.0/0 (any)"}, Nets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
	return o
}

func (o *panObjects) addAddressEntry(e *bsNode) {
	name := panName(e)
	if name == "" {
		return
	}
	comment := ptrStr(e.val("description"))
	switch {
	case e.has("ip-netmask"):
		v := e.val("ip-netmask")
		d := panAddrValue(name, v)
		d.Comment = comment
		o.setAddr(name, d)
	case e.has("ip-range"):
		v := e.val("ip-range")
		d := panAddrValue(name, v)
		d.Comment = comment
		o.setAddr(name, d)
	case e.has("fqdn"):
		o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: "fqdn",
			Values: []string{e.val("fqdn")}, Comment: comment})
	case e.has("ip-wildcard"):
		o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: "wildcard",
			Values: []string{e.val("ip-wildcard") + " (wildcard mask)"}, Comment: comment})
	default:
		o.setAddr(name, &addrDesc{Name: name, Kind: "address", Type: "unknown",
			Values: []string{"No address value"}, Comment: comment})
	}
}

// panAddrValue describes a literal address value: CIDR, bare host or a
// "from-to" IPv4 range. Anything else is an "unknown" type with the raw text.
func panAddrValue(name, v string) *addrDesc {
	if net, ok := toNet(v); ok {
		val := net.String()
		if net.Bits() == net.Addr().BitLen() {
			val += " (host)"
		}
		var nets []netip.Prefix
		if net.Bits() != 0 {
			nets = []netip.Prefix{net}
		}
		b := net.Bits() > 0 && net.Bits() < net.Addr().BitLen()
		return &addrDesc{Name: name, Kind: "address", Type: "ipmask", Values: []string{val}, Nets: nets, IsNetwork: &b}
	}
	if lo, hi, ok := strings.Cut(v, "-"); ok {
		a, err1 := netip.ParseAddr(strings.TrimSpace(lo))
		b, err2 := netip.ParseAddr(strings.TrimSpace(hi))
		if err1 == nil && err2 == nil && a.Is4() && b.Is4() && u32(a) <= u32(b) {
			return &addrDesc{Name: name, Kind: "address", Type: "iprange",
				Values: []string{fmt.Sprintf("%s-%s", a, b)}, Nets: panRangeNets(a, b)}
		}
		if err1 == nil && err2 == nil && a.Is6() && b.Is6() && !a.Is4In6() && a.Compare(b) <= 0 {
			if nets, ok := fwanalysis.RangeNetsAll(a, b); ok {
				return &addrDesc{Name: name, Kind: "address", Type: "iprange",
					Values: []string{fmt.Sprintf("%s-%s", a, b)}, Nets: nets}
			}
		}
	}
	return &addrDesc{Name: name, Kind: "address", Type: "unknown", Values: []string{v}}
}

// freeze stops describeAddress from registering literals lazily. The built
// context is cached and shared between requests, so it must be read-only.
func (o *panObjects) freeze() { o.frozen = true }

// lazySet registers a lazily described literal during the build only.
func (o *panObjects) lazySet(name string, d *addrDesc) {
	if !o.frozen {
		o.setAddr(name, d)
	}
}

func (o *panObjects) setAddr(name string, d *addrDesc) {
	if _, ok := o.addr[name]; !ok {
		o.order = append(o.order, name)
	}
	o.addr[name] = d
}

func (o *panObjects) DescribeAddress(name string) any { return o.describeAddress(name) }

func (o *panObjects) describeAddress(name string) *addrDesc {
	if d, ok := o.addr[name]; ok {
		return d
	}
	if strings.EqualFold(name, "any") {
		return o.addr["all"]
	}
	// literal (CIDR / host / range) used directly in a rule: register on first use
	if d := panAddrValue(name, name); d.Type != "unknown" {
		d.Comment = ptrStr("")
		o.lazySet(name, d)
		return d
	}
	return &addrDesc{Name: name, Kind: "unknown", Type: "unknown",
		Values: []string{"Not contained in the export (e.g. a region, predefined or Panorama object)"}}
}

func (o *panObjects) Resolve(name string) []fwanalysis.Resolved {
	return o.resolve(name, map[string]bool{})
}

func (o *panObjects) resolve(name string, seen map[string]bool) []fwanalysis.Resolved {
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

func (o *panObjects) Nets(name string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range o.Resolve(name) {
		if d, ok := r.Data.(*addrDesc); ok {
			out = append(out, d.Nets...)
		}
	}
	return out
}

func (o *panObjects) Addr() fwanalysis.AddrCatalog {
	m := map[string]model.Address{}
	for _, n := range o.order {
		m[n] = o.addr[n].toModel()
	}
	return fwanalysis.AddrCatalog{Order: o.order, M: m}
}

// ---- services ---------------------------------------------------------------

func (o *panObjects) setSvc(name string, s *panSvc) {
	if _, ok := o.svc[name]; !ok {
		o.svcO = append(o.svcO, name)
	}
	o.svc[name] = s
}

// panPortAtoms turns a PAN-OS port list ("80,443,8000-8100") into atoms.
func panPortAtoms(protos []string, ports string) []fwanalysis.Atom {
	return bsPortAtoms(protos, bsSplitList(ports))
}

// registerApp synthesizes a service for rules whose traffic is restricted by
// App-ID rather than by ports: service "any" with specific applications
// (appDefault=false) or "application-default". The ports are not derivable
// from the export, so the atoms are unknown (paths show "unknown ports").
func (o *panObjects) registerApp(apps []string, appDefault bool) string {
	var name, text string
	switch {
	case panIsAny(apps) && appDefault:
		name, text = "application-default", "Default ports of whichever application is identified (App-ID)"
	case appDefault:
		name = "app-default:" + strings.Join(apps, ",")
		text = "Default ports of applications: " + strings.Join(apps, ", ")
	default:
		name = "app:" + strings.Join(apps, ",")
		text = "Applications (App-ID), any port: " + strings.Join(apps, ", ")
	}
	if _, ok := o.svc[name]; !ok {
		o.setSvc(name, &panSvc{unknown: true, text: text})
	}
	return name
}

func (o *panObjects) ServiceAtoms(name string) ([]fwanalysis.Atom, bool) {
	return o.serviceAtoms(name, map[string]bool{})
}

func (o *panObjects) serviceAtoms(name string, seen map[string]bool) ([]fwanalysis.Atom, bool) {
	if name == "ALL" {
		return []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}, true
	}
	s, ok := o.svc[name]
	if !ok || s.unknown || seen[name] {
		return nil, false
	}
	seen[name] = true
	if s.members == nil {
		return s.atoms, true
	}
	atoms := []fwanalysis.Atom{}
	for _, m := range s.members {
		a, ok := o.serviceAtoms(m, seen)
		if !ok {
			return nil, false
		}
		for _, x := range a {
			if !slices.Contains(atoms, x) {
				atoms = append(atoms, x)
			}
		}
	}
	return atoms, true
}

func (o *panObjects) DescribeService(name string) model.Service { return o.describeService(name) }

func (o *panObjects) describeService(name string) model.Service {
	if name == "ALL" {
		return model.Service{Name: name, Kind: "service", Values: []string{"Any protocol / any port"}, Category: ptrStr("")}
	}
	s, ok := o.svc[name]
	if !ok {
		return model.Service{Name: name, Kind: "unknown", Values: []string{"Not contained in the export"}}
	}
	if s.unknown {
		return model.Service{Name: name, Kind: "service", Values: []string{s.text}, Category: ptrStr("")}
	}
	text := "?"
	if atoms, ok := o.ServiceAtoms(name); ok {
		text = fwanalysis.AtomsText(atoms)
	}
	if s.members != nil {
		return model.Service{Name: name, Kind: "group", Members: s.members, Values: []string{text}, Category: ptrStr("")}
	}
	return model.Service{Name: name, Kind: "service", Values: []string{text}, Category: ptrStr("")}
}

func panRangeNets(a, b netip.Addr) []netip.Prefix {
	n, _ := fwanalysis.RangeNets(a, b)
	return n
}
