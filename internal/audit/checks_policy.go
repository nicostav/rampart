package audit

import (
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

// Policy checks (vendor-agnostic, over the normalized model.Policy list).

func init() {
	RegisterCheck(CheckDef{Name: "policy_disabled", Category: CatPolicy, DefaultSeverity: SevInfo, Run: checkPolicyDisabled})
	RegisterCheck(CheckDef{Name: "policy_unnamed", Category: CatPolicy, DefaultSeverity: SevInfo, Run: checkPolicyUnnamed})
	RegisterCheck(CheckDef{Name: "policy_all_service", Category: CatPolicy, DefaultSeverity: SevHigh, Run: checkPolicyAllService})
	RegisterCheck(CheckDef{Name: "policy_any_source_wan", Category: CatPolicy, DefaultSeverity: SevCritical, Run: checkPolicyAnySourceWAN})
	RegisterCheck(CheckDef{Name: "policy_not_logged", Category: CatPolicy, DefaultSeverity: SevInfo, Run: checkPolicyNotLogged})
	RegisterCheck(CheckDef{Name: "policy_no_inspection", Category: CatPolicy, DefaultSeverity: SevInfo, Run: checkPolicyNoInspection})
	RegisterCheck(CheckDef{Name: "policy_zero_traffic", Category: CatPolicy, DefaultSeverity: SevInfo, Run: checkPolicyZeroTraffic})
	RegisterCheck(CheckDef{Name: "policy_unknown_object", Category: CatPolicy, DefaultSeverity: SevMedium, Run: checkPolicyUnknownObject})
	RegisterCheck(CheckDef{Name: "policy_shadowed", Category: CatPolicy, DefaultSeverity: SevMedium, Run: checkPolicyShadowed})
}

func checkPolicyDisabled(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, p := range site.Policies {
		if p.Implicit || p.Status == "" || p.Status == "enable" {
			continue
		}
		out = append(out, fmtFinding(polRef(p), "rule is %s", p.Status))
	}
	return out
}

func checkPolicyUnnamed(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, p := range site.Policies {
		if p.Implicit || p.Name != "" {
			continue
		}
		out = append(out, fmtFinding(polRef(p), "rule has no name/comment"))
	}
	return out
}

func checkPolicyAllService(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, p := range site.Policies {
		// synthesized tunnel policies must stay broad — not a finding
		if p.Implicit || p.Tunnel || p.Action != "accept" || !containsAllSvc(p.Service) || !p.NewConnections() || p.IPv6Only() || p.UserChain() || p.Negated() {
			continue
		}
		out = append(out, fmtFinding(polRef(p), "accept rule allows ALL services"))
	}
	return out
}

func checkPolicyAnySourceWAN(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	kinds := zoneKinds(site)
	hasWAN := false
	for _, k := range kinds {
		if k == "wan" {
			hasWAN = true
		}
	}
	if !hasWAN {
		return nil
	}
	var out []model.Finding
	for _, p := range site.Policies {
		if p.Implicit || p.Tunnel || p.Action != "accept" || !containsAll(p.Srcaddr) || !p.NewConnections() || p.IPv6Only() || p.UserChain() || p.Negated() {
			continue
		}
		// explicit WAN zone, or "(any)"/"any" which includes the WAN zone
		hit := false
		for _, z := range p.Srcintf {
			if isAnyIntf(z) || kinds[z] == "wan" {
				hit = true
				break
			}
		}
		if hit {
			out = append(out, fmtFinding(polRef(p), "accepts any source from the internet (WAN zone in src)"))
		}
	}
	return out
}

func checkPolicyNotLogged(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, p := range site.Policies {
		if p.Implicit || p.Tunnel || p.Action != "accept" || p.Logtraffic == "all" {
			continue
		}
		out = append(out, fmtFinding(polRef(p), "not all sessions logged (log=%q)", p.Logtraffic))
	}
	return out
}

// FortiGate carries utm_status/profiles; MikroTik has no such field (nil),
// so this check only fires where the data exists.
func checkPolicyNoInspection(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, p := range site.Policies {
		if p.Implicit || p.Tunnel || p.Action != "accept" {
			continue
		}
		if p.UTMStatus != nil && *p.UTMStatus != "enable" {
			out = append(out, fmtFinding(polRef(p), "no security profiles / UTM (utm_status=%s)", *p.UTMStatus))
		}
	}
	return out
}

func checkPolicyZeroTraffic(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, p := range site.Policies {
		if p.Implicit {
			continue
		}
		if v, ok := p.BytesNumVal(); ok && v == 0 {
			out = append(out, fmtFinding(polRef(p), "0 B traffic since counter reset"))
		}
	}
	return out
}

func checkPolicyUnknownObject(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, p := range site.Policies {
		if p.Implicit {
			continue
		}
		var unknown []string
		for _, a := range append(append([]string{}, p.Srcaddr...), p.Dstaddr...) {
			if isAllAddr(a) {
				continue
			}
			if _, ok := site.Addresses[a]; !ok {
				unknown = append(unknown, "address "+a)
			}
		}
		for _, s := range p.Service {
			if isAllSvc(s) {
				continue
			}
			if _, ok := site.Services[s]; !ok {
				unknown = append(unknown, "service "+s)
			}
		}
		if len(unknown) > 0 {
			out = append(out, fmtFinding(polRef(p), "references unknown objects: %s", strings.Join(unknown, ", ")))
		}
	}
	return out
}

// checkPolicyShadowed implements first-match shadowing: policy i is reported
// when an earlier enabled policy j (same chain) matches a superset of its
// traffic — then i is unreachable (different action) or redundant (same).
func checkPolicyShadowed(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	if ctx == nil || ctx.Obj == nil {
		return out
	}
	pols := site.Policies
	// resolve every enabled policy once (not once per pair), and keep the
	// earlier policies of each chain together so a pair is never built across
	// chains
	byChain := map[string][]*policyInfo{}
	for i := range pols {
		sub := pols[i]
		if !enabledPolicy(sub) {
			continue
		}
		pi := newPolicyInfo(ctx, sub)
		for _, cover := range byChain[sub.Chain] {
			if cover.pol.Terminal() && cover.covers(pi) {
				verb := "shadowed: all its traffic is already matched by earlier policy " + cover.pol.ID
				if cover.pol.Action == sub.Action {
					verb = "redundant: fully covered by earlier policy " + cover.pol.ID + " (same action)"
				}
				f := fmtFinding(polRef(sub), "%s", verb)
				f.Related = polRef(cover.pol)
				out = append(out, f)
				break
			}
		}
		byChain[sub.Chain] = append(byChain[sub.Chain], pi)
	}
	return out
}
