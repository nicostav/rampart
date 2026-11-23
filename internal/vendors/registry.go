package vendors

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

// Vendor is the parser contract (port of vendors/__init__.py).
type Vendor interface {
	Build(configFiles []string, countersFile string) (data *model.Site, ctx *fwanalysis.Ctx, err error)
	Sniff(text string) bool
}

var registry = map[string]Vendor{}

// Register adds a vendor parser; called from each vendor package's init().
func Register(name string, v Vendor) { registry[name] = v }

// Names returns the sorted registered vendor names.
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Get returns a registered vendor.
func Get(name string) (Vendor, bool) {
	v, ok := registry[name]
	return v, ok
}

// Detect sniffs the first bytes of the given files and returns a vendor name.
// Defaults to "fortigate" when nothing matches (legacy Python behaviour).
func Detect(paths []string) string {
	scores := map[string]int{}
	for _, p := range paths {
		head, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if len(head) > 200_000 {
			head = head[:200_000]
		}
		text := string(head)
		for name, v := range registry {
			if v.Sniff(text) {
				scores[name]++
			}
		}
	}
	best, bestScore := "fortigate", 0
	for name, s := range scores {
		if s > bestScore || (s == bestScore && name < best) {
			best, bestScore = name, s
		}
	}
	return best
}

// ErrNoVendors is returned when no parser is registered yet (phase 2).
func ErrNoVendors(vendor string) error {
	return fmt.Errorf("vendor %q has no parser registered yet (registered: [%s]) — vendor parsers land in phase 2",
		vendor, strings.Join(Names(), ", "))
}

// redacted is the placeholder written instead of secret values in the JSON
// output (the review UI and any exported data.json must never carry keys).
const redacted = "[redacted]"

// redactSecretKeys replaces the values of the given keys in a settings map
// (as produced by mtSettings / fgSettings) with "[redacted]" when present.
// The key stays visible so the review shows that a secret is configured.
func redactSecretKeys(settings map[string]any, keys ...string) {
	for _, k := range keys {
		if _, ok := settings[k]; ok {
			settings[k] = redacted
		}
	}
}
