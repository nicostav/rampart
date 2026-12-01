package audit

import (
	"fmt"
	"slices"
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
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

func polLabel(p model.PolRef) string {
	if p.Name != "" && p.Name != "(no name)" {
		return fmt.Sprintf("#%s %s", p.ID, p.Name)
	}
	return "#" + p.ID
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
