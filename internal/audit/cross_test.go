package audit

import (
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

func TestRunCross(t *testing.T) {
	rs := defaultRules(t)
	ref := func(site, id, name string) model.PolRef { return model.PolRef{Site: site, ID: id, Name: name} }
	info := &fwanalysis.CrossInfo{
		Partial: []fwanalysis.PartialRule{{Site: "HQ", PeerSite: "BR", Policy: ref("HQ", "1", "USERS_TO_ERP"),
			Left: []fwanalysis.Atom{{Proto: "tcp", Lo: 8443, Hi: 8443}}, Via: []model.PolRef{ref("BR", "11", "ERP")}},
			{Site: "BR", PeerSite: "HQ", Policy: ref("BR", "40", "WEB_IN"), Inbound: true,
				Left: []fwanalysis.Atom{{Proto: "tcp", Lo: 5900, Hi: 5900}}, Via: []model.PolRef{ref("HQ", "9", "WEB_OUT")}}},
		Pairs: []fwanalysis.PairAtoms{
			{FromSite: "HQ", ToSite: "BR", Out: ref("HQ", "3", "JUMP"), In: ref("BR", "13", "ADMIN"), Atoms: []fwanalysis.Atom{{Proto: "tcp", Lo: 23, Hi: 23}}},
			{FromSite: "HQ", ToSite: "BR", Out: ref("HQ", "5", "WEB"), In: ref("BR", "15", "WEB"), Atoms: []fwanalysis.Atom{{Proto: "tcp", Lo: 443, Hi: 443}}},
			{FromSite: "HQ", ToSite: "BR", Out: ref("HQ", "6", "ALL"), In: ref("BR", "16", "ALL"), Atoms: []fwanalysis.Atom{{Proto: "any"}}},
			{FromSite: "HQ", ToSite: "BR", Out: ref("HQ", "7", "UNK"), In: ref("BR", "17", "UNK"), Atoms: nil},
			{FromSite: "BR", ToSite: "HQ", Out: ref("BR", "20", "LDAP"), In: ref("HQ", "30", "LDAP"), Atoms: []fwanalysis.Atom{{Proto: "tcp", Lo: 389, Hi: 389}}},
		},
	}
	got := RunCross(info, rs)
	if brTexts := strings.Join(keysOf(got["BR"]), "\n"); len(got["BR"]) != 1 ||
		!strings.Contains(brTexts, "policy:40|accepts TCP 5900 from HQ, but the matching policies there (#9 WEB_OUT) never send it") {
		t.Errorf("BR should only have the inbound partial rule (LDAP is the low tier, handled per firewall): %v", keysOf(got["BR"]))
	}
	texts := strings.Join(keysOf(got["HQ"]), "\n")
	for _, want := range []string{
		"cross-partial-rule|policy:1|allows TCP 8443 towards BR, but the matching policies there (#11 ERP) do not accept it",
		"cross-cleartext-end-to-end|policy:3|cleartext telnet (tcp/23) is accepted on both ends and passes end to end to BR (#13 ADMIN)",
	} {
		if !strings.Contains(texts, want) {
			t.Errorf("missing %q in\n%s", want, texts)
		}
	}
	if len(got["HQ"]) != 2 {
		t.Errorf("only the partial rule and the telnet pair expected, got\n%s", texts)
	}
	// cross rules never run in a single-firewall audit
	for _, f := range Run(testSite("fortigate", nil), testCtx(), rs) {
		if strings.HasPrefix(f.Key, "cross-") {
			t.Errorf("cross rule ran in a single-firewall audit: %v", f)
		}
	}
}
