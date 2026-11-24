package vendors

import (
	"regexp"
	"slices"
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

// pfSense / OPNsense vendor parsers. Both are FreeBSD forks sharing one
// config format (a single config.xml document), so one implementation is
// registered under two names; the flavor only shows up in meta.vendor and in
// Sniff (the XML root element: <pfsense …> vs <opnsense …>).

const (
	pfsenseVendor  = "pfsense"
	opnsenseVendor = "opnsense"
)

func init() {
	Register(pfsenseVendor, bsVendorImpl{flavor: pfsenseVendor})
	Register(opnsenseVendor, bsVendorImpl{flavor: opnsenseVendor})
}

type bsVendorImpl struct{ flavor string }

// bsRootRE matches the document element of a config.xml backup.
var bsRootRE = map[string]*regexp.Regexp{
	pfsenseVendor:  regexp.MustCompile(`<pfsense[\s>/]`),
	opnsenseVendor: regexp.MustCompile(`<opnsense[\s>/]`),
}

func (v bsVendorImpl) Sniff(text string) bool {
	head := text
	if len(head) > 8192 {
		head = head[:8192]
	}
	return bsRootRE[v.flavor].MatchString(head)
}

func (v bsVendorImpl) Build(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error) {
	return bsBuild(v.flavor, configFiles, countersFile)
}

// bsActionMap maps pfSense rule <type> values to the normalized action.
var bsActionMap = map[string]string{
	"pass":   "accept",
	"block":  "deny",
	"reject": "deny",
}

// bsSettings converts a config.xml node into the settings map used by
// model.VPN entries: single children become strings, repeated children become
// lists, nested elements become nested maps. Keys keep their XML spelling
// (hyphens/underscores) so redactSecretKeys can match them.
func bsSettings(n *bsNode) map[string]any {
	m := map[string]any{}
	if n == nil {
		return m
	}
	counts := map[string]int{}
	for _, c := range n.Children {
		counts[c.Name]++
	}
	seen := map[string]int{}
	for _, c := range n.Children {
		var v any
		if len(c.Children) > 0 {
			v = bsSettings(c)
		} else {
			v = strings.TrimSpace(c.Text)
		}
		if counts[c.Name] > 1 {
			seen[c.Name]++
			if seen[c.Name] == 1 {
				m[c.Name] = []any{v}
			} else {
				m[c.Name] = append(m[c.Name].([]any), v)
			}
		} else {
			m[c.Name] = v
		}
	}
	return m
}

// bsSecretKeys are redacted wherever they appear in bsSettings maps
// (IPsec PSKs, OpenVPN/WireGuard keys, …).
var bsSecretKeys = []string{
	"pre-shared-key", "preshared-key", "preshared_key", "psk", "secret",
	"shared-key", "shared_key", "private-key", "private_key",
	"tls", "tls-static-key", "tls_static_key",
}

// bsRedact replaces secret values with "[redacted]" at any nesting depth
// (pfSense nests the PSK under <authentication><pre-shared-key>, …).
func bsRedact(s map[string]any) {
	for k, v := range s {
		if slices.Contains(bsSecretKeys, k) {
			s[k] = redacted
			continue
		}
		switch t := v.(type) {
		case map[string]any:
			bsRedact(t)
		case []any:
			for _, e := range t {
				if sub, ok := e.(map[string]any); ok {
					bsRedact(sub)
				}
			}
		}
	}
}

// bsSplitList splits a comma-separated config.xml list value.
func bsSplitList(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func bsIsTrue(n *bsNode, path ...string) bool {
	// pfSense/OPNsense spell "enabled" inconsistently: <enable/>, <enabled/>,
	// or a non-empty value. An absent element means disabled.
	c := n.at(path...)
	if c == nil {
		return false
	}
	t := strings.TrimSpace(c.Text)
	return t == "" || t == "1" || strings.EqualFold(t, "yes") || strings.EqualFold(t, "on") || strings.EqualFold(t, "true")
}
