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

// secretSubstrings: a settings key containing any of these (after lowercasing
// and mapping "_" to "-") holds a secret. FortiGate spells keys like
// psksecret, psksecret-remote, ppk-secret, auth-pwd or passwd; RouterOS and
// pfSense use hyphen/underscore forms of preshared-key, private-key, ...
var secretSubstrings = []string{
	"secret", "passw", "passphrase", "psk", "preshared", "pre-shared",
	"private", "token", "community", "shared-key", "authkey",
}

// secretTokens match whole hyphen-separated words ("pass" must not hit
// "passive"/"bypass").
var secretTokens = []string{"pass", "pwd", "tls"}

// isSecretKey reports whether a settings key names a secret value. It is the
// single rule shared by every vendor parser, so new keys are covered without
// maintaining per-vendor denylists. "key" only counts as the last word, so
// "key-size", "keylife" and "public-key" stay visible.
func isSecretKey(k string) bool {
	k = strings.ToLower(strings.ReplaceAll(k, "_", "-"))
	if strings.Contains(k, "public") || strings.Contains(k, "pubkey") {
		return false
	}
	for _, sub := range secretSubstrings {
		if strings.Contains(k, sub) {
			return true
		}
	}
	toks := strings.FieldsFunc(k, func(r rune) bool { return r == '-' || r == '/' || r == ' ' })
	for i, t := range toks {
		if t == "key" && i == len(toks)-1 {
			return true
		}
		for _, st := range secretTokens {
			if t == st {
				return true
			}
		}
	}
	return false
}

// redactSecrets replaces the values of secret-looking keys with "[redacted]"
// at any nesting depth (maps and lists of maps). Keys stay visible so the
// review shows that a secret is configured.
func redactSecrets(m map[string]any) map[string]any {
	for k, v := range m {
		if isSecretKey(k) {
			m[k] = redacted
			continue
		}
		switch t := v.(type) {
		case map[string]any:
			redactSecrets(t)
		case []any:
			for _, e := range t {
				if sub, ok := e.(map[string]any); ok {
					redactSecrets(sub)
				}
			}
		}
	}
	return m
}
