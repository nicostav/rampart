package diff

import (
	"fmt"
	"strings"

	"rampart/internal/model"
)

// drop removes empty values: an empty field and an absent one are the same.
func drop(f map[string]string) map[string]string {
	for k, v := range f {
		if v == "" {
			delete(f, k)
		}
	}
	return f
}

// Address objects: used_in, zones and resolved are derived from policies and
// other objects, so they are not compared (a policy change already shows).
func diffAddresses(a, b map[string]model.Address) []Change {
	conv := func(m map[string]model.Address) map[string]map[string]string {
		out := make(map[string]map[string]string, len(m))
		for n, x := range m {
			out[n] = drop(map[string]string{
				"kind":      x.Kind,
				"type":      x.Type,
				"values":    list(x.Values),
				"members":   list(x.Members),
				"comment":   ptr(x.Comment),
				"interface": ptr(x.Interface),
			})
		}
		return out
	}
	return diffNamed(conv(a), conv(b))
}

func diffServices(a, b map[string]model.Service) []Change {
	conv := func(m map[string]model.Service) map[string]map[string]string {
		out := make(map[string]map[string]string, len(m))
		for n, x := range m {
			out[n] = drop(map[string]string{
				"kind":     x.Kind,
				"values":   list(x.Values),
				"members":  list(x.Members),
				"category": ptr(x.Category),
			})
		}
		return out
	}
	return diffNamed(conv(a), conv(b))
}

func diffZones(a, b []*model.Zone) []Change {
	conv := func(zs []*model.Zone) map[string]map[string]string {
		out := map[string]map[string]string{}
		for _, z := range zs {
			if z == nil {
				continue
			}
			var info []string
			for _, i := range z.Info {
				if !strings.HasPrefix(i, "Peer: ") { // written by the cross-site linking, not part of the config
					info = append(info, i)
				}
			}
			f := map[string]string{
				"kind":          z.Kind,
				"subnet_source": z.SubnetSource,
				"info":          strings.Join(info, "; "),
				"objects":       list(z.Objects),
			}
			if z.IntrazoneAllow {
				f["intrazone_allow"] = "true"
			}
			for _, s := range z.Subnets {
				f["subnet "+s.Name] = list(s.Values)
			}
			out[z.Name] = drop(f)
		}
		return out
	}
	return diffNamed(conv(a), conv(b))
}

// VPN: every entry becomes one flat field map keyed "<section> <name>"; phase
// 2 entries, identities, peers and selectors are folded into their parent's
// fields (prefixed), so a changed lifetime shows under the tunnel it belongs
// to. Secrets are already "[redacted]" in the model, so a changed key is not
// visible (and never leaked).
func diffVPN(a, b model.VPN) []Change {
	return diffNamed(vpnFields(a), vpnFields(b))
}

func vpnFields(v model.VPN) map[string]map[string]string {
	out := map[string]map[string]string{}
	named := func(section string, name string, f map[string]string) {
		key := section + " " + name
		for dup := 2; out[key] != nil; dup++ { // names are not unique everywhere
			key = fmt.Sprintf("%s %s (%d)", section, name, dup)
		}
		out[key] = drop(f)
	}
	ipsec := func(section string, list_ []model.IPsec) {
		for _, t := range list_ {
			f := map[string]string{}
			settingsMap("", t.Settings, f)
			for _, p := range t.Phase2 {
				settingsMap("phase2 "+p.Name, p.Settings, f)
			}
			for _, s := range t.Local {
				f["local "+s.Name] = plain(s.Values)
			}
			for _, s := range t.Remote {
				f["remote "+s.Name] = plain(s.Values)
			}
			for _, id := range t.Identities {
				settingsMap("identity "+id.Name, id.Settings, f)
			}
			named(section, t.Name, f)
		}
	}
	ipsec("ipsec", v.IPsec)
	ipsec("dialup", v.Dialup)
	for _, n := range v.IPsecProposals {
		f := map[string]string{}
		settingsMap("", n.Settings, f)
		named("ipsec proposal", n.Name, f)
	}
	for _, n := range v.IPsecModeCfg {
		f := map[string]string{}
		settingsMap("", n.Settings, f)
		named("ipsec mode-cfg", n.Name, f)
	}
	for _, w := range v.Wireguard {
		f := map[string]string{}
		settingsMap("", w.Settings, f)
		for _, p := range w.Peers {
			settingsMap("peer "+p.Name, p.Settings, f)
		}
		named("wireguard", w.Name, f)
	}
	ssl := map[string]string{}
	settingsMap("", v.SSL.Settings, ssl)
	for i, r := range v.SSL.AuthRules {
		settingsMap(fmt.Sprintf("auth-rule %d", i+1), r, ssl)
	}
	for _, p := range v.SSL.Portals {
		settingsMap("portal "+p.Name, p.Settings, ssl)
	}
	if len(ssl) > 0 {
		out["ssl-vpn"] = drop(ssl)
	}
	return out
}
