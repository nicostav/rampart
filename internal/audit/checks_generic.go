package audit

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

// Vendor-neutral object / service / NAT hygiene checks plus the rule-hygiene
// checks that need the raw config (fasttrack, floating rules, NAT exemptions).

func init() {
	RegisterCheck(CheckDef{Name: "object_unresolved", Category: CatObject, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} }, Run: checkObjectUnresolved})
	RegisterCheck(CheckDef{Name: "service_broad_range", Category: CatObject, DefaultSeverity: SevMedium,
		NewParams: func() any { return &broadRangeParams{MinPorts: 20000} }, Run: checkServiceBroadRange})
	RegisterCheck(CheckDef{Name: "policy_cleartext_service", Category: CatPolicy, DefaultSeverity: SevMedium,
		NewParams: func() any {
			return &cleartextParams{Ports: defaultCleartextPorts, LowPorts: defaultCleartextLowPorts, MaxSpan: 16}
		}, Run: checkPolicyCleartext})
	RegisterCheck(CheckDef{Name: "nat_all_ports", Category: CatPolicy, DefaultSeverity: SevHigh,
		NewParams: func() any { return &struct{}{} }, Run: checkNatAllPorts})
	RegisterCheck(CheckDef{Name: "nat_cleartext_forward", Category: CatPolicy, DefaultSeverity: SevHigh,
		NewParams: func() any { return &portListParams{Ports: defaultCleartextForwardPorts} }, Run: checkNatCleartext})
	RegisterCheck(CheckDef{Name: "mt_fasttrack_ipsec", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} }, Run: checkMtFasttrackIPsec})
	RegisterCheck(CheckDef{Name: "mt_srcnat_ipsec_exemption", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} }, Run: checkMtSrcnatExemption})
	RegisterCheck(CheckDef{Name: "bsd_floating_no_quick", Category: CatPolicy, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} }, Run: checkBsdFloatingNoQuick})
}

var defaultCleartextPorts = []string{
	"ftp:tcp/21", "telnet:tcp/23", "tftp:udp/69", "pop3:tcp/110", "imap:tcp/143",
	"netbios-ssn:tcp/139", "rexec/rlogin:tcp/512-513",
}

// protocols that are cleartext but ubiquitous inside a LAN (AD, monitoring):
// reported, but only as low
var defaultCleartextLowPorts = []string{"ldap:tcp/389", "ldap:udp/389", "snmp:udp/161"}

var defaultCleartextForwardPorts = []string{
	"ftp:tcp/21", "telnet:tcp/23", "tftp:udp/69", "pop3:tcp/110", "imap:tcp/143",
	"ldap:tcp/389", "netbios-ssn:tcp/139", "smb:tcp/445",
}

type broadRangeParams struct {
	MinPorts int `yaml:"min_ports"` // flag a tcp/udp range spanning at least this many ports
}

type cleartextParams struct {
	Ports    []string `yaml:"ports"`     // cleartext protocols reported as medium
	LowPorts []string `yaml:"low_ports"` // common-in-LAN cleartext protocols reported as low
	MaxSpan  int      `yaml:"max_span"`  // only services spanning at most this many ports count as "the protocol"
}

// portListParams: entries are "label:proto/port" or "label:proto/lo-hi".
type portListParams struct {
	Ports []string `yaml:"ports"`
}

type portSpec struct {
	label, proto string
	lo, hi       int
}

func parsePortSpecs(in []string) []portSpec {
	var out []portSpec
	for _, s := range in {
		label, rest, ok := strings.Cut(s, ":")
		if !ok {
			label, rest = s, s
		}
		proto, ports, ok := strings.Cut(rest, "/")
		if !ok {
			continue
		}
		lo, hi := ports, ports
		if a, b, isRange := strings.Cut(ports, "-"); isRange {
			lo, hi = a, b
		}
		l, e1 := strconv.Atoi(lo)
		h, e2 := strconv.Atoi(hi)
		if e1 != nil || e2 != nil {
			continue
		}
		out = append(out, portSpec{label: label, proto: strings.ToLower(proto), lo: l, hi: h})
	}
	return out
}

// matchSpecs returns the labels of the specs overlapped by (proto, lo..hi).
func matchSpecs(specs []portSpec, proto string, lo, hi int) []string {
	var out []string
	for _, s := range specs {
		if s.proto == strings.ToLower(proto) && lo <= s.hi && hi >= s.lo {
			label := fmt.Sprintf("%s (%s/%d", s.label, s.proto, s.lo)
			if s.hi != s.lo {
				label += fmt.Sprintf("-%d", s.hi)
			}
			out = append(out, label+")")
		}
	}
	return out
}

// ---- unresolved references ------------------------------------------------

// checkObjectUnresolved: a group/alias lists a member that is not defined.
func checkObjectUnresolved(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, name := range sortedKeys(site.Addresses) {
		a := site.Addresses[name]
		for _, m := range a.Members {
			x, ok := site.Addresses[m]
			if ok && x.Kind != "unknown" {
				continue
			}
			ref := m
			if i := strings.LastIndex(m, "/"); i >= 0 {
				ref = m[i+1:] // "ALIAS/entry" members of an alias
			}
			out = append(out, fmtFinding("object:"+name, "group references %q, which is not defined in the export", ref))
		}
	}
	for _, name := range sortedKeys(site.Services) {
		s := site.Services[name]
		for _, m := range s.Members {
			if x, ok := site.Services[m]; ok && x.Kind == "unknown" {
				out = append(out, fmtFinding("object:"+name, "service group references %q, which is not defined in the export", m))
			}
		}
	}
	return out
}

// ---- broad service ranges -------------------------------------------------

func checkServiceBroadRange(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*broadRangeParams)
	if ctx == nil || ctx.Obj == nil || params.MinPorts <= 0 {
		return nil
	}
	broad := map[string]string{} // leaf service -> its widest range text
	for _, name := range sortedKeys(site.Services) {
		s := site.Services[name]
		if s.Kind == "group" || s.Kind == "builtin" || isAllSvc(name) || isPredefinedService(s) {
			continue
		}
		atoms, ok := ctx.Obj.ServiceAtoms(name)
		if !ok {
			continue
		}
		for _, a := range atoms {
			if (a.Proto == "tcp" || a.Proto == "udp" || a.Proto == "sctp") && a.Hi-a.Lo+1 >= params.MinPorts {
				broad[name] = fmt.Sprintf("%s %d-%d", strings.ToUpper(a.Proto), a.Lo, a.Hi)
				break
			}
		}
	}
	var out []model.Finding
	for _, name := range sortedKeys(broad) {
		out = append(out, fmtFinding("object:"+name, "service covers %s (%d or more ports)", broad[name], params.MinPorts))
	}
	// groups that include a broad service (directly or nested)
	var includes func(name string, seen map[string]bool) string
	includes = func(name string, seen map[string]bool) string {
		if seen[name] {
			return ""
		}
		seen[name] = true
		for _, m := range site.Services[name].Members {
			if _, ok := broad[m]; ok {
				return m
			}
			if site.Services[m].Kind == "group" {
				if x := includes(m, seen); x != "" {
					return x
				}
			}
		}
		return ""
	}
	for _, name := range sortedKeys(site.Services) {
		if site.Services[name].Kind != "group" {
			continue
		}
		if m := includes(name, map[string]bool{}); m != "" {
			out = append(out, fmtFinding("object:"+name, "service group includes %q (%s)", m, broad[m]))
		}
	}
	return out
}

// ---- cleartext services on allow rules -----------------------------------

func checkPolicyCleartext(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*cleartextParams)
	if ctx == nil || ctx.Obj == nil {
		return nil
	}
	specs := parsePortSpecs(params.Ports)
	lowSpecs := parsePortSpecs(params.LowPorts)
	var out []model.Finding
	for _, pol := range site.Policies {
		if pol.Implicit || pol.Tunnel || pol.Action != "accept" || !enabledPolicy(pol) || !pol.NewConnections() || pol.IPv6Only() || pol.UserChain() || pol.Negated() {
			continue
		}
		atoms := fwanalysis.PolicyAtoms(ctx, pol)
		if atoms == nil {
			continue // unknown services: no verdict
		}
		var hits, lowHits []string
		for _, a := range atoms {
			// ALL and wide ranges are the all-service / broad-range checks'
			// business; only specific services count as "the protocol"
			if a.Proto == "any" || a.Hi-a.Lo+1 > params.MaxSpan {
				continue
			}
			for _, h := range matchSpecs(specs, a.Proto, a.Lo, a.Hi) {
				if !slices.Contains(hits, h) {
					hits = append(hits, h)
				}
			}
			for _, h := range matchSpecs(lowSpecs, a.Proto, a.Lo, a.Hi) {
				if !slices.Contains(lowHits, h) {
					lowHits = append(lowHits, h)
				}
			}
		}
		if len(hits)+len(lowHits) == 0 {
			continue
		}
		f := fmtFinding(polRef(pol), "accepts cleartext protocols: %s", strings.Join(append(hits, lowHits...), ", "))
		if len(hits) == 0 {
			f.Severity = SevLow
		}
		out = append(out, f)
	}
	return out
}

// ---- NAT forwards ----------------------------------------------------------

type natForward struct {
	ref, name string
	allPorts  bool
	proto     string // "", "tcp", "udp" …
	lo, hi    int    // external port range when !allPorts
	anySource bool   // no source restriction on the forward itself (when known)
}

// parsePortRange accepts "80", "8000-8010", "8000:8010"; ok=false if empty/other.
func parsePortRange(s string) (lo, hi int, ok bool) {
	s = strings.TrimSpace(strings.Split(s, ",")[0])
	if s == "" {
		return 0, 0, false
	}
	a, b, isRange := strings.Cut(strings.ReplaceAll(s, ":", "-"), "-")
	l, e1 := strconv.Atoi(a)
	if e1 != nil {
		return 0, 0, false
	}
	h := l
	if isRange {
		var e2 error
		if h, e2 = strconv.Atoi(b); e2 != nil {
			return 0, 0, false
		}
	}
	return l, h, true
}

// natForwards lists the destination-NAT / VIP / port-forward / 1:1 entries of a
// site (FortiGate, MikroTik, pfSense/OPNsense; other vendors yield none).
func natForwards(site *model.Site, ctx *fwanalysis.Ctx) []natForward {
	raw := ctxRaw(ctx)
	var out []natForward
	switch site.Meta.Vendor {
	case "fortigate":
		for _, e := range vendors.FgLookup(raw, "firewall vip").Entries {
			f := natForward{ref: "object:" + e.Name, name: e.Name, anySource: true}
			if !strings.EqualFold(strings.Join(fgVals(e.Settings, "portforward"), ""), "enable") {
				f.allPorts = true
			} else {
				f.proto = strings.ToLower(strings.Join(fgVals(e.Settings, "protocol"), ""))
				if f.proto == "" {
					f.proto = "tcp"
				}
				var ok bool
				if f.lo, f.hi, ok = parsePortRange(strings.Join(fgVals(e.Settings, "extport"), "")); !ok {
					f.allPorts = true
				}
			}
			out = append(out, f)
		}
	case "mikrotik":
		for i, e := range vendors.MtLookup(raw, "ip", "firewall", "nat").Entries {
			if e["chain"] != "dstnat" || e["action"] != "dst-nat" || mtYes(e["disabled"]) {
				continue
			}
			name := e["comment"]
			if name == "" {
				name = fmt.Sprintf("dstnat #%d", i+1)
			}
			f := natForward{ref: "setting:ip/firewall/nat/" + name, name: name, proto: strings.ToLower(e["protocol"]),
				anySource: e["src-address"] == "" && e["src-address-list"] == ""}
			var ok bool
			if f.lo, f.hi, ok = parsePortRange(e["dst-port"]); !ok {
				f.allPorts = true
			}
			out = append(out, f)
		}
	case "pfsense", "opnsense":
		nat := vendors.BsLookup(raw, "nat")
		for _, r := range nat.Kids("rule") {
			if r.Has("disabled") || r.Val("target") == "" {
				continue
			}
			name := r.Val("descr")
			if name == "" {
				name = "port-forward-" + r.Val("target")
			}
			f := natForward{ref: "object:nat:" + name, name: name, proto: strings.ToLower(r.Val("protocol")), anySource: true}
			var ok bool
			if f.lo, f.hi, ok = parsePortRange(r.Val("destination", "port")); !ok {
				f.allPorts = true
			}
			out = append(out, f)
		}
		for _, r := range nat.Kids("onetoone") {
			name := r.Val("descr")
			if name == "" {
				name = "1:1 " + r.Val("external")
			}
			out = append(out, natForward{ref: "setting:nat/onetoone/" + name, name: name, allPorts: true, anySource: true})
		}
	}
	return out
}

// checkNatAllPorts: a VIP / dst-nat / 1:1 mapping without a port restriction
// exposes every port of the internal host; only the policy limits it.
func checkNatAllPorts(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, f := range natForwards(site, ctx) {
		if f.allPorts {
			out = append(out, fmtFinding(f.ref, "%q maps every port to the internal host (no port restriction in the NAT entry)", f.name))
		}
	}
	return out
}

// checkNatCleartext: a port forward publishes a cleartext protocol.
func checkNatCleartext(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	specs := parsePortSpecs(p.(*portListParams).Ports)
	var out []model.Finding
	for _, f := range natForwards(site, ctx) {
		if f.allPorts {
			continue
		}
		protos := []string{f.proto}
		if f.proto == "" || f.proto == "any" {
			protos = []string{"tcp", "udp"}
		}
		var hits []string
		for _, pr := range protos {
			hits = append(hits, matchSpecs(specs, pr, f.lo, f.hi)...)
		}
		if len(hits) > 0 {
			text := fmt.Sprintf("%q publishes cleartext %s", f.name, strings.Join(hits, ", "))
			if f.anySource {
				text += " (no source restriction on the NAT entry)"
			}
			out = append(out, fmtFinding(f.ref, "%s", text))
		}
	}
	return out
}

// ---- MikroTik: fasttrack / srcnat vs IPsec ---------------------------------

func mtHasIPsec(raw any) bool {
	for _, p := range vendors.MtLookup(raw, "ip", "ipsec", "policy").Entries {
		if !mtYes(p["disabled"]) && p["dst-address"] != "" {
			return true
		}
	}
	return len(vendors.MtLookup(raw, "ip", "ipsec", "peer").Entries) > 0
}

// checkMtFasttrackIPsec: fasttracked packets skip the IPsec policy lookup, so
// a fasttrack rule needs an exception (ipsec-policy=…none, or an earlier
// forward accept for ipsec-policy traffic) when the router terminates IPsec.
func checkMtFasttrackIPsec(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	raw := ctxRaw(ctx)
	if !mtHasIPsec(raw) {
		return nil
	}
	var out []model.Finding
	exempt := false // an earlier forward accept that matches ipsec traffic
	for i, e := range vendors.MtLookup(raw, "ip", "firewall", "filter").Entries {
		if mtYes(e["disabled"]) || (e["chain"] != "forward" && e["chain"] != "") {
			continue
		}
		pol := e["ipsec-policy"]
		switch e["action"] {
		case "accept":
			if pol != "" && !strings.Contains(pol, "none") {
				exempt = true
			}
		case "fasttrack-connection":
			if exempt || strings.Contains(pol, "none") {
				continue
			}
			out = append(out, fmtFinding(fmt.Sprintf("policy:%d", i+1),
				"fasttrack without an IPsec exception (no ipsec-policy=in,none/out,none match and no earlier accept for IPsec traffic): fasttracked packets can bypass IPsec policies"))
		}
	}
	return out
}

// checkMtSrcnatExemption: a masquerade/src-nat rule without an ipsec-policy
// exemption (own match or an earlier srcnat accept for the VPN networks)
// translates tunnel traffic too.
func checkMtSrcnatExemption(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	raw := ctxRaw(ctx)
	if !mtHasIPsec(raw) {
		return nil
	}
	var out []model.Finding
	exempt := false
	for i, e := range vendors.MtLookup(raw, "ip", "firewall", "nat").Entries {
		if mtYes(e["disabled"]) || e["chain"] != "srcnat" {
			continue
		}
		switch e["action"] {
		case "accept":
			// an explicit no-NAT rule for VPN traffic
			if strings.Contains(e["ipsec-policy"], "none") || e["dst-address"] != "" || e["dst-address-list"] != "" {
				exempt = true
			}
		case "masquerade", "src-nat":
			if exempt || strings.Contains(e["ipsec-policy"], "none") {
				continue
			}
			name := e["comment"]
			if name == "" {
				name = fmt.Sprintf("srcnat #%d", i+1)
			}
			out = append(out, fmtFinding("setting:ip/firewall/nat/"+name,
				"%s translates all outbound traffic without a no-NAT exemption for IPsec (ipsec-policy=out,none or an earlier srcnat accept): tunnel traffic is masqueraded and no longer matches the IPsec policies", name))
		}
	}
	return out
}

// ---- pfSense / OPNsense: floating rule without quick -----------------------

// checkBsdFloatingNoQuick: a floating rule that is not "quick" does not stop
// evaluation (last match wins), so a later interface rule can override it.
// pfSense: <floating>yes</floating> without <quick>; OPNsense MVC rules only
// carry an explicit <quick>0</quick> for floating rules.
func checkBsdFloatingNoQuick(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	raw := ctxRaw(ctx)
	var out []model.Finding
	emit := func(id, descr string) {
		if descr == "" {
			descr = "(no description)"
		}
		out = append(out, fmtFinding("policy:"+id, "floating rule %q is not quick: later interface rules can override it (last match wins)", descr))
	}
	for i, r := range vendors.BsLookup(raw, "filter").Kids("rule") {
		if r.Has("disabled") || !strings.EqualFold(r.Val("floating"), "yes") {
			continue
		}
		if q := strings.ToLower(r.Val("quick")); q == "yes" || q == "1" {
			continue
		}
		id := r.Val("tracker")
		if id == "" {
			id = strconv.Itoa(i + 1)
		}
		emit(id, r.Val("descr"))
	}
	for _, r := range vendors.BsLookup(raw, "OPNsense", "Firewall", "Filter", "rules").Kids("rule") {
		if q := strings.ToLower(r.Val("quick")); q != "0" && q != "no" {
			continue
		}
		if en := r.Val("enabled"); en == "0" {
			continue
		}
		id := r.Attr("uuid")
		if id == "" {
			id = r.Val("sequence")
		}
		d := r.Val("description")
		emit(id, d)
	}
	return out
}
