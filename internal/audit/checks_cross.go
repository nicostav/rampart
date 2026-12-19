package audit

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// Cross-site checks: they need two linked firewalls (a multi-site review), so
// they only produce findings in /api/review, never in a single-firewall audit.

func init() {
	RegisterCheck(CheckDef{Name: "cross_partial_rule", Category: CatPolicy, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} }, RunCross: checkCrossPartialRule})
	RegisterCheck(CheckDef{Name: "cross_cleartext_end_to_end", Category: CatPolicy, DefaultSeverity: SevMedium,
		NewParams: func() any {
			return &cleartextParams{Ports: defaultCleartextPorts, MaxSpan: 16}
		}, RunCross: checkCrossCleartext})
}

func init() {
	RegisterCheck(CheckDef{Name: "cross_vpn_lifetime", Category: CatVPN, DefaultSeverity: SevLow,
		NewParams: func() any { return &struct{}{} }, RunCross: checkCrossVPNLifetime})
}

func polLabel(p model.PolRef) string {
	if p.Name != "" && p.Name != "(no name)" {
		return fmt.Sprintf("#%s %s", model.PolicyNum(p.ID), p.Name)
	}
	return "#" + model.PolicyNum(p.ID)
}

// checkCrossPartialRule: the rule is paired with the peer, but only a part of
// its services passes (e.g. it allows 443+8443, the peer accepts 443 only).
func checkCrossPartialRule(info *fwanalysis.CrossInfo, _ any) []CrossFinding {
	var out []CrossFinding
	seen := map[string]bool{}
	for _, pr := range info.Partial {
		var via []string
		for _, v := range pr.Via {
			via = append(via, polLabel(v))
		}
		slices.Sort(via)
		text := fmt.Sprintf("allows %s towards %s, but the matching policies there (%s) do not accept it: that part of the rule can never be used",
			fwanalysis.AtomsText(pr.Left), pr.PeerSite, strings.Join(via, "; "))
		if pr.Inbound {
			text = fmt.Sprintf("accepts %s from %s, but the matching policies there (%s) never send it: that part of the rule can never be used",
				fwanalysis.AtomsText(pr.Left), pr.PeerSite, strings.Join(via, "; "))
		}
		k := pr.Site + "|" + pr.Policy.ID + "|" + text
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, CrossFinding{Site: pr.Site, Finding: fmtFinding("policy:"+pr.Policy.ID, "%s", text)})
	}
	return out
}

// checkCrossCleartext: a cleartext protocol is accepted on both ends, so it
// really passes between the sites (the per-firewall check only knows one side).
func checkCrossCleartext(info *fwanalysis.CrossInfo, p any) []CrossFinding {
	params := p.(*cleartextParams)
	specs := parsePortSpecs(params.Ports)
	var out []CrossFinding
	for _, pair := range info.Pairs {
		if pair.Atoms == nil {
			continue
		}
		var hits []string
		for _, a := range pair.Atoms {
			if a.Proto == "any" || a.Hi-a.Lo+1 > params.MaxSpan {
				continue
			}
			for _, h := range matchSpecs(specs, a.Proto, a.Lo, a.Hi) {
				if !slices.Contains(hits, h) {
					hits = append(hits, h)
				}
			}
		}
		if len(hits) == 0 {
			continue
		}
		out = append(out, CrossFinding{Site: pair.FromSite, Finding: fmtFinding("policy:"+pair.Out.ID,
			"cleartext %s is accepted on both ends and passes end to end to %s (%s)", strings.Join(hits, ", "), pair.ToSite, polLabel(pair.In))})
	}
	return out
}

// ---- VPN lifetimes across a link -------------------------------------------

var durUnitRe = regexp.MustCompile(`(\d+)([wdhms])`)

// parseLifetime reads "86400", "8h", "1d", "1h30m" (RouterOS) as seconds.
func parseLifetime(v string) (int, bool) {
	v = strings.TrimSpace(strings.ToLower(v))
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return n, true
	}
	mult := map[string]int{"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
	total, found := 0, false
	rest := durUnitRe.ReplaceAllStringFunc(v, func(m string) string {
		sub := durUnitRe.FindStringSubmatch(m)
		n, _ := strconv.Atoi(sub[1])
		total += n * mult[sub[2]]
		found = true
		return ""
	})
	if !found || strings.TrimSpace(rest) != "" {
		return 0, false
	}
	return total, true
}

func fmtLifetime(sec int) string {
	switch {
	case sec%86400 == 0:
		return fmt.Sprintf("%ds (%dd)", sec, sec/86400)
	case sec%3600 == 0:
		return fmt.Sprintf("%ds (%dh)", sec, sec/3600)
	case sec%60 == 0:
		return fmt.Sprintf("%ds (%dm)", sec, sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}

// lifetimeOf returns the lifetime stated by the first of keys that parses.
func lifetimeOf(settings map[string]any, keys ...string) (int, bool) {
	for _, k := range keys {
		for _, v := range settingStrings(settings[k]) {
			if n, ok := parseLifetime(v); ok {
				return n, true
			}
		}
	}
	return 0, false
}

func findIPsec(vpn *model.VPN, name string) *model.IPsec {
	if vpn == nil || name == "" {
		return nil
	}
	for i := range vpn.IPsec {
		if vpn.IPsec[i].Name == name {
			return &vpn.IPsec[i]
		}
	}
	return nil
}

// phase-1 (IKE SA) and phase-2 (IPsec SA) lifetime keys per vendor export:
// FortiGate keylife / keylifeseconds, pfSense/OPNsense lifetime, MikroTik the
// profile's lifetime (exposed as profile-lifetime)
var (
	ikeLifetimeKeys   = []string{"keylife", "lifetime", "profile-lifetime"}
	childLifetimeKeys = []string{"keylifeseconds", "lifetime"}
)

// checkCrossVPNLifetime: the two ends of a link state different IKE / IPsec SA
// lifetimes. Only values both exports state are compared (a vendor default is
// not in the export).
func checkCrossVPNLifetime(info *fwanalysis.CrossInfo, _ any) []CrossFinding {
	var out []CrossFinding
	for _, l := range info.Links {
		ea, eb := findIPsec(info.VPN[l.SiteA], l.Phase1A), findIPsec(info.VPN[l.SiteB], l.Phase1B)
		if ea == nil || eb == nil {
			continue
		}
		emit := func(what string, a, b int) {
			if a == b {
				return
			}
			for _, side := range []struct {
				site, peer, name string
				mine, theirs     int
			}{{l.SiteA, l.SiteB, ea.Name, a, b}, {l.SiteB, l.SiteA, eb.Name, b, a}} {
				out = append(out, CrossFinding{Site: side.site, Finding: fmtFinding("vpn:phase1 "+side.name,
					"%s lifetime differs from peer %s: %s here, %s there (informational: IKEv2 tolerates it, IKEv1 peers rekey at different times)",
					what, side.peer, fmtLifetime(side.mine), fmtLifetime(side.theirs))})
			}
		}
		if a, okA := lifetimeOf(ea.Settings, ikeLifetimeKeys...); okA {
			if b, okB := lifetimeOf(eb.Settings, ikeLifetimeKeys...); okB {
				emit("IKE SA", a, b)
			}
		}
		// phase 2: compare only when each side states exactly one value
		one := func(e *model.IPsec) (int, bool) {
			vals := map[int]bool{}
			for _, p2 := range e.Phase2 {
				if n, ok := lifetimeOf(p2.Settings, childLifetimeKeys...); ok {
					vals[n] = true
				}
			}
			if len(vals) != 1 {
				return 0, false
			}
			for n := range vals {
				return n, true
			}
			return 0, false
		}
		if a, okA := one(ea); okA {
			if b, okB := one(eb); okB {
				emit("IPsec SA (phase 2)", a, b)
			}
		}
	}
	return out
}
