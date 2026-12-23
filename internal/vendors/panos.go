package vendors

import (
	"regexp"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// Palo Alto Networks PAN-OS vendor parser. Input is the XML configuration
// export of ONE firewall ("Export named configuration snapshot" in the web UI,
// or /api/?type=export&category=configuration): a <config> document whose
// <devices><entry name="localhost.localdomain"> holds <network> (interfaces,
// virtual routers, IKE/IPsec) and <vsys><entry name="vsys1"> (zones, objects,
// rulebase). The generic XML tree reader of pfSense/OPNsense (bsNode) is
// reused: PAN-OS lists are <entry name="…"> / <member> elements, read through
// the panEntries / panMembers helpers below.
//
// Scope: one device, one vsys (vsys1, or the first one; the others are
// reported as a warning). Panorama exports (device groups / templates) are
// rejected with a clear error.

const panosVendor = "panos"

func init() { Register(panosVendor, "Palo Alto (PAN-OS)", panosVendorImpl{}) }

type panosVendorImpl struct{}

var (
	// <config version="10.2.0" urldb="paloaltonetworks" detail-version="10.2.3">
	panConfigRE = regexp.MustCompile(`<config\s[^>]*\bversion="[^"]*"`)
	panURLDBRE  = regexp.MustCompile(`<config\s[^>]*\burldb="`)
)

func (panosVendorImpl) Sniff(text string) bool {
	head := text
	if len(head) > 8192 {
		head = head[:8192]
	}
	if panURLDBRE.MatchString(head) {
		return true
	}
	// no urldb attribute (older / hand-edited exports): require the device tree
	return panConfigRE.MatchString(head) && strings.Contains(text, "<devices>")
}

func (panosVendorImpl) Build(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error) {
	return panBuild(configFiles, countersFile)
}

// ---- tree helpers ---------------------------------------------------------

// panEntries returns the <entry> children of the element at path.
func panEntries(n *bsNode, path ...string) []*bsNode {
	return n.at(path...).kids("entry")
}

// panName is the name attribute of an <entry>.
func panName(n *bsNode) string {
	if n == nil {
		return ""
	}
	return n.Attrs["name"]
}

// panMembers returns the trimmed <member> texts below the element at path.
func panMembers(n *bsNode, path ...string) []string {
	var out []string
	for _, m := range n.at(path...).kids("member") {
		if t := strings.TrimSpace(m.Text); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// panYes reports whether the element at path has the value "yes".
func panYes(n *bsNode, path ...string) bool {
	return strings.EqualFold(n.val(path...), "yes")
}

// panFlag is panYes with a default for absent elements.
func panFlag(n *bsNode, def bool, path ...string) bool {
	if !n.has(path...) {
		return def
	}
	return panYes(n, path...)
}

// panIsAny reports whether a member list is empty or contains "any".
func panIsAny(l []string) bool {
	if len(l) == 0 {
		return true
	}
	for _, x := range l {
		if strings.EqualFold(x, "any") {
			return true
		}
	}
	return false
}
