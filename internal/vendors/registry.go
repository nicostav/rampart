package vendors

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// Vendor is the parser contract (port of vendors/__init__.py).
type Vendor interface {
	Build(configFiles []string, countersFile string) (data *model.Site, ctx *fwanalysis.Ctx, err error)
	Sniff(text string) bool
}

var registry = map[string]Vendor{}

// labels holds the display label per registered vendor name.
var labels = map[string]string{}

// Info is what a person sees for a vendor. The registered name is the stable
// key (database, API, rule YAML, CLI); the label is only for display and
// leads with the company or product a user knows, the OS in brackets.
type Info struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

// Register adds a vendor parser; called from each vendor package's init().
// label is the display text, e.g. "Fortinet FortiGate (FortiOS)".
func Register(name, label string, v Vendor) {
	if _, dup := registry[name]; dup {
		panic("vendors: duplicate registration of " + name)
	}
	if label == "" {
		panic("vendors: empty label for " + name)
	}
	registry[name] = v
	labels[name] = label
}

// Label returns the display label of a vendor, or the name itself when the
// vendor is not registered (legacy rows).
func Label(name string) string {
	if l, ok := labels[name]; ok {
		return l
	}
	return name
}

// List returns every registered vendor with its label, sorted by label.
func List() []Info {
	out := make([]Info, 0, len(registry))
	for n := range registry {
		out = append(out, Info{Name: n, Label: labels[n]})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Label), strings.ToLower(out[j].Label)
		if a != b {
			return a < b
		}
		return out[i].Name < out[j].Name
	})
	return out
}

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

// sniffBytes is how much of each file Detect reads.
const sniffBytes = 200_000

// ErrUnknownVendor is returned by Detect when no parser recognizes the files.
var ErrUnknownVendor = errors.New("could not recognize the config format")

// Detect sniffs the head of the given files and returns the vendor name with
// the most matches (ties broken by name). It fails when no file can be read or
// no parser recognizes any of them — guessing a vendor would parse e.g. a
// pfSense file as FortiGate and show garbage.
func Detect(paths []string) (string, error) {
	scores := map[string]int{}
	var readErr error
	for _, p := range paths {
		head, err := readHead(p, sniffBytes)
		if err != nil {
			readErr = err
			continue
		}
		text := string(head)
		for name, v := range registry {
			if v.Sniff(text) {
				scores[name]++
			}
		}
	}
	best, bestScore := "", 0
	for _, name := range Names() { // sorted: deterministic on ties
		if s := scores[name]; s > bestScore {
			best, bestScore = name, s
		}
	}
	if best == "" {
		if readErr != nil {
			return "", fmt.Errorf("cannot read config for vendor detection: %w", readErr)
		}
		return "", fmt.Errorf("%w (supported: %s) — select the vendor explicitly",
			ErrUnknownVendor, strings.Join(Names(), ", "))
	}
	return best, nil
}

// CheckMismatch fails when the files are clearly another vendor's: none of them
// matches the chosen vendor's Sniff while some other registered parser
// recognizes them. Files nobody recognizes pass (a sparse export of the right
// vendor must still parse); it only stops e.g. an OPNsense config.xml being
// read as an empty MikroTik export.
func CheckMismatch(vendor string, paths []string) error {
	chosen, ok := registry[vendor]
	if !ok {
		return nil
	}
	other := ""
	for _, p := range paths {
		head, err := readHead(p, sniffBytes)
		if err != nil {
			continue
		}
		text := string(head)
		if chosen.Sniff(text) {
			return nil
		}
		for _, name := range Names() {
			if name != vendor && registry[name].Sniff(text) && other == "" {
				other = name
			}
		}
	}
	if other == "" {
		return nil
	}
	return fmt.Errorf("the file looks like %s, but this firewall is set to %s", other, vendor)
}

// readHead reads at most n bytes from the start of a file.
func readHead(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	m, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return buf[:m], nil
}

// ErrNoVendors is returned when the requested vendor has no registered parser.
func ErrNoVendors(vendor string) error {
	return fmt.Errorf("unknown vendor %q (registered: %s)", vendor, strings.Join(Names(), ", "))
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
var secretTokens = []string{"pass", "pwd"}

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
	if len(toks) == 1 && toks[0] == "tls" {
		return true // the OpenVPN <tls> static key blob; "tls-min-version" and friends stay visible
	}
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

// warnList joins at most five names for a warning, with a "+N more" tail.
func warnList(names []string) string {
	if len(names) <= 5 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s, +%d more", strings.Join(names[:5], ", "), len(names)-5)
}
