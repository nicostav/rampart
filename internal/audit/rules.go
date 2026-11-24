package audit

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

// rules.default.yaml is the built-in rule set, embedded in the binary.
//
//go:embed rules.default.yaml
var defaultRulesYAML []byte

// ruleYAML is one rule as written in a rules file. Pointer fields mark
// "explicitly set" so a user file can override single fields of a default
// rule by key.
type ruleYAML struct {
	Key      string    `yaml:"key"`
	Check    *string   `yaml:"check"`
	Vendor   *string   `yaml:"vendor"`
	Category *string   `yaml:"category"`
	Severity *string   `yaml:"severity"`
	Enabled  *bool     `yaml:"enabled"`
	Title    *string   `yaml:"title"`
	CIS      *string   `yaml:"cis"`
	Params   yaml.Node `yaml:"params"` // zero Kind = absent
}

type rulesFile struct {
	Rules []ruleYAML `yaml:"rules"`
}

// Rule is a compiled (validated) rule ready to run.
type Rule struct {
	Key      string
	Check    string
	Vendor   string   // raw vendor field (may be a comma-separated list)
	Vendors  []string // parsed vendor list: "any" and/or registered vendor names
	Category string
	Severity string
	Enabled  bool
	Title    string
	CIS      string

	def    *CheckDef
	params any
}

// matchesVendor reports whether the rule applies to a site of the given vendor.
func (r *Rule) matchesVendor(vendor string) bool {
	for _, v := range r.Vendors {
		if v == "any" || v == vendor {
			return true
		}
	}
	return false
}

// Rules is a compiled rule set.
type Rules struct {
	Version  string   // content hash; cache key for audit results
	List     []Rule   // in file order (defaults first, then new user keys)
	Warnings []string // non-fatal problems (unknown check, bad enum, dup key…)
}

// Load builds the rule set: embedded defaults merged with the optional user
// file at userPath (full field-level merge by key; user entries may add new
// keys or set enabled:false to disable a default). An unreadable/invalid user
// file is an error — callers decide to keep the last good set.
func Load(userPath string) (*Rules, error) {
	base, err := parseRulesFile(defaultRulesYAML)
	if err != nil {
		return nil, fmt.Errorf("embedded default rules: %w", err)
	}
	merged := map[string]ruleYAML{}
	var order []string
	add := func(r ruleYAML, warn func(string)) {
		if r.Key == "" {
			warn("rule without key skipped")
			return
		}
		if _, dup := merged[r.Key]; dup {
			warn("duplicate rule key " + r.Key + " (last wins)")
		}
		if _, ok := merged[r.Key]; !ok {
			order = append(order, r.Key)
		}
		merged[r.Key] = r
	}
	var warns []string
	for _, r := range base.Rules {
		add(r, func(s string) { warns = append(warns, "default rules: "+s) })
	}

	userHash := ""
	if userPath != "" {
		data, err := os.ReadFile(userPath)
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("rules file %s: %w", userPath, err)
		}
		if err == nil {
			userHash = hashBytes(data)
			uf, err := parseRulesFile(data)
			if err != nil {
				return nil, fmt.Errorf("rules file %s: %w", userPath, err)
			}
			for _, r := range uf.Rules {
				if r.Key == "" {
					warns = append(warns, "user rules: rule without key skipped")
					continue
				}
				if base2, ok := merged[r.Key]; ok {
					merged[r.Key] = mergeRule(base2, r)
				} else {
					order = append(order, r.Key)
					merged[r.Key] = r
				}
			}
		}
	}

	rs := &Rules{Version: hashBytes(defaultRulesYAML) + ":" + userHash, Warnings: warns}
	for _, key := range order {
		r, err := compileRule(merged[key])
		if err != nil {
			rs.Warnings = append(rs.Warnings, err.Error())
			continue
		}
		rs.List = append(rs.List, *r)
	}
	return rs, nil
}

// mergeRule overlays the non-nil fields of override onto base.
func mergeRule(base, override ruleYAML) ruleYAML {
	if override.Check != nil {
		base.Check = override.Check
	}
	if override.Vendor != nil {
		base.Vendor = override.Vendor
	}
	if override.Category != nil {
		base.Category = override.Category
	}
	if override.Severity != nil {
		base.Severity = override.Severity
	}
	if override.Enabled != nil {
		base.Enabled = override.Enabled
	}
	if override.Title != nil {
		base.Title = override.Title
	}
	if override.CIS != nil {
		base.CIS = override.CIS
	}
	if override.Params.Kind != 0 {
		base.Params = override.Params
	}
	return base
}

// ruleFields are the allowed keys of a rule entry (checked manually so that
// `params` can stay a yaml.Node for per-check strict decoding).
var ruleFields = map[string]bool{
	"key": true, "check": true, "vendor": true, "category": true,
	"severity": true, "enabled": true, "title": true, "cis": true, "params": true,
}

func parseRulesFile(data []byte) (rulesFile, error) {
	var raw struct {
		Rules []yaml.Node `yaml:"rules"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // only "rules" allowed at top level
	if err := dec.Decode(&raw); err != nil {
		return rulesFile{}, err
	}
	out := rulesFile{}
	for i, n := range raw.Rules {
		var keys map[string]yaml.Node
		if err := n.Decode(&keys); err != nil {
			return out, fmt.Errorf("rule #%d: %w", i+1, err)
		}
		for k := range keys {
			if !ruleFields[k] {
				return out, fmt.Errorf("rule #%d: unknown field %q", i+1, k)
			}
		}
		var r ruleYAML
		if err := n.Decode(&r); err != nil {
			return out, fmt.Errorf("rule #%d: %w", i+1, err)
		}
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

func compileRule(r ruleYAML) (*Rule, error) {
	checkName := ""
	if r.Check != nil {
		checkName = *r.Check
	}
	def, ok := registry[checkName]
	if !ok {
		return nil, fmt.Errorf("rule %q: unknown check %q (registered: %v)", r.Key, checkName, CheckNames())
	}
	out := &Rule{
		Key:     r.Key,
		Check:   checkName,
		Vendor:  "any",
		Enabled: true,
		def:     def,
		params:  def.NewParams(),
	}
	if r.Vendor != nil {
		out.Vendor = *r.Vendor
	}
	for _, v := range strings.Split(out.Vendor, ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		out.Vendors = append(out.Vendors, v)
		if v != "any" && !slices.Contains(vendors.Names(), v) {
			return nil, fmt.Errorf("rule %q: bad vendor %q (any|%s)", r.Key, v, strings.Join(vendors.Names(), "|"))
		}
	}
	if len(out.Vendors) == 0 {
		out.Vendors = []string{"any"}
	}
	out.Category = def.Category
	if r.Category != nil {
		out.Category = *r.Category
	}
	if !categories[out.Category] {
		return nil, fmt.Errorf("rule %q: bad category %q", r.Key, out.Category)
	}
	out.Severity = def.DefaultSeverity
	if r.Severity != nil {
		out.Severity = *r.Severity
	}
	if _, ok := sevRank[out.Severity]; !ok {
		return nil, fmt.Errorf("rule %q: bad severity %q (critical|high|medium|low|info)", r.Key, out.Severity)
	}
	if r.Enabled != nil {
		out.Enabled = *r.Enabled
	}
	if r.Title != nil {
		out.Title = *r.Title
	}
	if out.Title == "" {
		out.Title = r.Key
	}
	if r.CIS != nil {
		out.CIS = *r.CIS
	}
	if r.Params.Kind != 0 && r.Params.Tag != "!!null" {
		// decode params strictly into the check's params struct
		raw, err := yaml.Marshal(r.Params)
		if err != nil {
			return nil, fmt.Errorf("rule %q: params: %w", r.Key, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(out.params); err != nil {
			return nil, fmt.Errorf("rule %q: params: %w", r.Key, err)
		}
	}
	return out, nil
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Store holds the current rule set and hot-reloads the user file when it
// changes on disk (mtime+size signature) — no restart needed after editing
// e.g. /data/rules.yaml in the container volume. A broken user file never
// takes the audit down: the last good set is kept and the error is surfaced
// as a warning on the Rules.
type Store struct {
	mu    sync.Mutex
	path  string
	sig   string
	rules *Rules
}

func NewStore(userPath string) *Store {
	s := &Store{path: userPath}
	s.reload(true)
	return s
}

func (s *Store) reload(force bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sig := ""
	if s.path != "" {
		if st, err := os.Stat(s.path); err == nil {
			sig = fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
		}
	}
	if !force && sig == s.sig && s.rules != nil {
		return
	}
	rules, err := Load(s.path)
	if err != nil {
		if s.rules != nil {
			kept := *s.rules
			kept.Warnings = append([]string{err.Error()}, kept.Warnings...)
			s.rules = &kept
		} else {
			// no last-good set (e.g. defaults broken — should not happen):
			// fall back to defaults only
			if d, derr := Load(""); derr == nil {
				d.Warnings = append([]string{err.Error()}, d.Warnings...)
				s.rules = d
			}
		}
	} else {
		s.rules = rules
	}
	s.sig = sig
}

// Get returns the current rule set, reloading the user file if it changed.
func (s *Store) Get() *Rules {
	s.reload(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rules
}

// RunSite audits one site with the store's current rules.
func (s *Store) RunSite(site *model.Site, ctx *fwanalysis.Ctx) ([]model.Finding, *Rules) {
	rs := s.Get()
	return Run(site, ctx, rs), rs
}

// sortedKeys is a small helper for deterministic iteration in checks.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
