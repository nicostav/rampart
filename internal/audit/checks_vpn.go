package audit

import (
	"regexp"
	"strconv"
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

// VPN / crypto checks over model.VPN (settings maps as exported).

func init() {
	RegisterCheck(CheckDef{Name: "vpn_weak_crypto", Category: CatVPN, DefaultSeverity: SevHigh,
		NewParams: func() any {
			return &weakCryptoParams{
				WeakEnc:    []string{"des", "3des"},
				WeakHash:   []string{"md5", "sha1"},
				MinDHGroup: 14,
				RequirePFS: true,

				FlagAggressive: true,
			}
		},
		Run: checkVPNWeakCrypto})
	RegisterCheck(CheckDef{Name: "vpn_wg_no_psk", Category: CatVPN, DefaultSeverity: SevInfo,
		NewParams: func() any { return &wgPSKParams{RequirePSK: true} },
		Run:       checkWireGuardPSK})
}

type weakCryptoParams struct {
	WeakEnc    []string `yaml:"weak_enc"`     // weak encryption algorithm tokens
	WeakHash   []string `yaml:"weak_hash"`    // weak hash/auth algorithm tokens
	MinDHGroup int      `yaml:"min_dh_group"` // minimum acceptable DH group
	RequirePFS bool     `yaml:"require_pfs"`  // flag PFS disabled
	// FlagAggressive flags IKEv1 aggressive mode (phase-1 "mode" /
	// "exchange-mode" = aggressive)
	FlagAggressive bool `yaml:"flag_aggressive"`
}

type wgPSKParams struct {
	RequirePSK bool `yaml:"require_psk"`
}

var numRe = regexp.MustCompile(`\d+`)
var tokenRe = regexp.MustCompile(`[^a-z0-9]+`)

// cryptoEntries flattens the vpn.* settings maps into (refName, settings)
// pairs to scan.
func cryptoEntries(vpn model.VPN) []struct {
	name     string
	settings map[string]any
} {
	var out []struct {
		name     string
		settings map[string]any
	}
	add := func(name string, settings map[string]any) {
		if name == "" {
			name = "?"
		}
		out = append(out, struct {
			name     string
			settings map[string]any
		}{name, settings})
	}
	for _, p := range vpn.IPsecProposals {
		add("proposal "+p.Name, p.Settings)
	}
	for _, e := range vpn.IPsec {
		add("phase1 "+e.Name, e.Settings)
		for _, p2 := range e.Phase2 {
			add("phase2 "+e.Name+"/"+p2.Name, p2.Settings)
		}
	}
	for _, e := range vpn.Dialup {
		add("dialup "+e.Name, e.Settings)
		for _, p2 := range e.Phase2 {
			add("dialup "+e.Name+"/"+p2.Name, p2.Settings)
		}
	}
	return out
}

func checkVPNWeakCrypto(site *model.Site, _ *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*weakCryptoParams)
	weakEnc := lowerSet(params.WeakEnc)
	weakHash := lowerSet(params.WeakHash)
	var out []model.Finding
	for _, e := range cryptoEntries(site.VPN) {
		seen := map[string]bool{}
		emit := func(text string) {
			if !seen[text] {
				seen[text] = true
				out = append(out, fmtFinding("vpn:"+e.name, "%s", text))
			}
		}
		for _, key := range sortedKeys(e.settings) {
			// FortiGate stores every setting as a list (["3des-sha1"]),
			// pfSense/OPNsense nest some as maps ({"name": "3des"}); the
			// others use plain strings.
			names := settingStrings(e.settings[key])
			if len(names) == 0 {
				continue
			}
			lv := strings.ToLower(strings.Join(names, " "))
			lk := strings.ToLower(key)
			if params.FlagAggressive && (lk == "mode" || lk == "exchange-mode") && strings.Contains(lv, "aggressive") {
				emit("IKE aggressive mode in " + key + " (PSK hash can be captured and cracked offline)")
			}
			// weak algorithm tokens (handles "aes256-sha1", "sha256,md5", …)
			for _, tok := range tokenRe.Split(lv, -1) {
				if weakEnc[tok] {
					emit("weak encryption algorithm '" + tok + "' in " + key)
				}
				if weakHash[tok] {
					emit("weak hash algorithm '" + tok + "' in " + key)
				}
			}
			// DH groups: dedicated dh keys ("dh-group", "dhgrp", "pfs-group")
			// carry group numbers directly; FortiGate proposal strings carry
			// the group as trailing token ("aes256-sha256 14")
			if strings.Contains(lk, "dh") || strings.Contains(lk, "pfs") {
				for _, m := range numRe.FindAllString(lv, -1) {
					if n, err := strconv.Atoi(m); err == nil && n > 0 && n < 64 && n < params.MinDHGroup {
						emit("weak DH group " + m + " in " + key + " (min " + strconv.Itoa(params.MinDHGroup) + ")")
					}
				}
			}
			if strings.Contains(lk, "dh") || strings.Contains(lk, "pfs") || strings.Contains(lk, "proposal") {
				if g, raw := modpGroup(lv); g > 0 && g < params.MinDHGroup {
					emit("weak DH group " + raw + " (group " + strconv.Itoa(g) + ") in " + key)
				}
			}
			if strings.Contains(lk, "proposal") {
				fields := strings.Fields(lv)
				if len(fields) > 1 {
					if n, err := strconv.Atoi(fields[len(fields)-1]); err == nil && n > 0 && n < 64 && n < params.MinDHGroup {
						emit("weak DH group " + fields[len(fields)-1] + " in proposal " + key + " (min " + strconv.Itoa(params.MinDHGroup) + ")")
					}
				}
			}
			// PFS explicitly disabled
			if params.RequirePFS && strings.Contains(lk, "pfs") &&
				(lv == "none" || lv == "off" || lv == "disable" || lv == "disabled" || lv == "0") {
				emit("PFS disabled in " + key)
			}
		}
	}
	return out
}

// settingStrings is settingNames that also descends into nested maps (values
// in key order), so {"name": "3des"} yields "3des".
func settingStrings(v any) []string {
	if m, ok := v.(map[string]any); ok {
		var out []string
		for _, k := range sortedKeys(m) {
			out = append(out, settingStrings(m[k])...)
		}
		return out
	}
	return settingNames(v)
}

// modpGroup extracts the DH group number from "modp2048" (RFC 3526 groups:
// modp2048 == group 14). Returns the group number and the raw token.
var modpRe = regexp.MustCompile(`modp\d+`)

func modpGroup(s string) (int, string) {
	m := modpRe.FindString(s)
	if m == "" {
		return 0, ""
	}
	bits, err := strconv.Atoi(strings.TrimPrefix(m, "modp"))
	if err != nil {
		return 0, ""
	}
	// map well-known modp sizes to IKE group numbers
	switch bits {
	case 768:
		return 1, m
	case 1024:
		return 2, m
	case 1536:
		return 5, m
	case 2048:
		return 14, m
	case 3072:
		return 15, m
	case 4096:
		return 16, m
	case 6144:
		return 17, m
	case 8192:
		return 18, m
	}
	return 0, ""
}

func checkWireGuardPSK(site *model.Site, _ *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*wgPSKParams)
	if !params.RequirePSK {
		return nil
	}
	var out []model.Finding
	for _, wg := range site.VPN.Wireguard {
		for _, peer := range wg.Peers {
			if _, ok := peer.Settings["preshared-key"]; !ok {
				out = append(out, fmtFinding("vpn:"+wg.Name+"/"+peer.Name,
					"WireGuard peer has no preshared-key (no additional forward secrecy)"))
			}
		}
	}
	return out
}

func lowerSet(in []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range in {
		m[strings.ToLower(s)] = true
	}
	return m
}
