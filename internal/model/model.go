// Package model defines the JSON data contract shared by every vendor parser
// and the web frontend. It is the Go port of the schema documented in
// vendors/base.py (Python reference implementation): every field tag matches
// the key the Python code emits in static/data.json, so the Go output is
// byte-compatible (modulo formatting and the "generated" timestamps).
package model

import (
	"encoding/json"
	"slices"
	"strings"
)

// TopLevel is the root of data.json.
type TopLevel struct {
	Generated string     `json:"generated"`
	Sites     []Site     `json:"sites"`
	Links     []Link     `json:"links"`
	Paths     []Path     `json:"paths"`
	OneSided  []OneSided `json:"one_sided"`
}

// Site is one firewall's normalized "data" dict (plus "id", appended by the
// caller after build, so it serializes last like in Python).
type Site struct {
	Meta      Meta               `json:"meta"`
	Zones     []*Zone            `json:"zones"`
	Policies  []Policy           `json:"policies"`
	Flows     []Flow             `json:"flows"`
	Addresses map[string]Address `json:"addresses"`
	Services  map[string]Service `json:"services"`
	VPN       VPN                `json:"vpn"`
	ID        string             `json:"id"`
}

type Meta struct {
	Hostname  string   `json:"hostname"`
	Vendor    string   `json:"vendor"`
	Sources   []string `json:"sources"`
	Generated string   `json:"generated"`
	// ConfigDate (YYYY-MM-DD) is when the config was exported/last changed,
	// read from the file itself when the format carries it (RouterOS export
	// header, pfSense/OPNsense revision time); empty otherwise.
	ConfigDate string `json:"config_date,omitempty"`
	// UploadedAt (YYYY-MM-DD) is when the active config file was uploaded;
	// set by the server only (fallback when the file has no date of its own).
	UploadedAt string   `json:"uploaded_at,omitempty"`
	Counters   bool     `json:"counters"`
	Warnings   []string `json:"warnings"`
}

type Zone struct {
	Name         string         `json:"name"`
	Kind         string         `json:"kind"` // internal | wan | ipsec | sslvpn
	Info         []string       `json:"info"`
	SubnetSource string         `json:"subnet_source"`
	Subnets      []ZoneSubnet   `json:"subnets"`
	Objects      []string       `json:"objects"`
	Mismatch     map[string]any `json:"mismatch"`
	// IntrazoneAllow: traffic between members of this zone is allowed without a policy
	// (FortiGate `set intrazone allow`).
	IntrazoneAllow bool `json:"intrazone_allow,omitempty"`
}

// ZoneSubnet is a subnet entry in the serialized zone ("nets" exists only in
// the internal ctx, not in the JSON).
type ZoneSubnet struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

type Flag struct {
	Key  string `json:"key"`
	Text string `json:"text"`
}

// Finding is one audit result. Findings are NOT part of data.json (the golden
// contract stays frozen): they are computed by internal/audit from the YAML
// rule set and served via the /api/.../audit endpoints.
type Finding struct {
	Key      string `json:"key"`           // rule key from rules.yaml
	Severity string `json:"severity"`      // critical | high | medium | low | info
	Category string `json:"category"`      // policy | object | zone | vpn | settings | hygiene
	Title    string `json:"title"`         // rule title from rules.yaml
	Text     string `json:"text"`          // concrete detail (which rule/object/value)
	Ref      string `json:"ref,omitempty"` // policy:<id> | object:<name> | zone:<name> | vpn:<name> | setting:<path>
	CIS      string `json:"cis,omitempty"` // benchmark reference from rules.yaml
	// Related is a second object this finding points at, same format as Ref
	// (policy-shadowed: the earlier policy that covers Ref).
	Related string `json:"related,omitempty"`
	// Family is the IP family of the policy Ref points at: "ipv6" or "dual".
	// Empty for IPv4 rules and for findings that do not point at a policy.
	Family string `json:"family,omitempty"`
}

// Maybe is a tri-state JSON value used where Python emits a key only sometimes
// but possibly with null/empty content: nil pointer + omitempty = absent,
// &Maybe{} = null, &Maybe{Val: x} = value.
type Maybe struct {
	Val any // nil => null
}

func (m *Maybe) MarshalJSON() ([]byte, error) {
	if m == nil || m.Val == nil {
		return []byte("null"), nil
	}
	return json.Marshal(m.Val)
}

// BytesNumVal returns the numeric counter and whether it was attached.
func (p *Policy) BytesNumVal() (float64, bool) {
	if p.BytesNum == nil {
		return 0, false
	}
	f, ok := p.BytesNum.Val.(float64)
	return f, ok
}

type Policy struct {
	Seq        int      `json:"seq"`
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Chain      string   `json:"chain,omitempty"` // mikrotik only
	Srcintf    []string `json:"srcintf"`
	Dstintf    []string `json:"dstintf"`
	Srcaddr    []string `json:"srcaddr"`
	Dstaddr    []string `json:"dstaddr"`
	Service    []string `json:"service"`
	Action     string   `json:"action"` // accept | deny
	Status     string   `json:"status"` // enable | disable
	Schedule   string   `json:"schedule"`
	Groups     []string `json:"groups"`
	Users      []string `json:"users"`
	Nat        string   `json:"nat"`
	Poolname   []string `json:"poolname"`
	Logtraffic string   `json:"logtraffic"`
	UTMStatus  *string  `json:"utm_status,omitempty"` // fortigate only, always present there (may be "disable")
	Comments   string   `json:"comments"`
	Flags      []Flag   `json:"flags"`
	Summary    string   `json:"summary"`
	// optional (counters / vendor specific)
	Bytes    *Maybe `json:"bytes,omitempty"`
	BytesNum *Maybe `json:"bytes_num,omitempty"`
	Profiles *Maybe `json:"profiles,omitempty"`
	Implicit bool   `json:"implicit,omitempty"`
	// ZoneScope restricts a rule by the relation of its two zones, which the
	// interface lists cannot express: "same" = source and destination zone are
	// the same (PAN-OS intrazone rules, intrazone-default), "different" = they
	// differ (interzone rules, interzone-default). Empty = no restriction.
	ZoneScope  string   `json:"zone_scope,omitempty"`
	GuiName    string   `json:"gui_name,omitempty"`    // fortigate counters only
	Tunnel     bool     `json:"tunnel,omitempty"`      // mikrotik synthesized tunnel policies
	SrcintfRaw []string `json:"srcintf_raw,omitempty"` // mikrotik negated-list raw value
	DstintfRaw []string `json:"dstintf_raw,omitempty"`
	// Match conditions the model does not understand (mikrotik: connection-state,
	// packet-mark, …), as "key=value". Such a rule matches a subset of what its
	// normalized fields say, so it must not be treated as covering other rules.
	Conditions []string `json:"conditions,omitempty"`
	// Family is the IP family the rule matches: empty = IPv4 (the default),
	// FamilyIPv6 = IPv6 only, FamilyDual = both (pfSense/OPNsense inet46).
	Family string `json:"family,omitempty"`
	// JumpTarget is the chain a RouterOS raw `jump` rule sends matching packets to.
	JumpTarget string `json:"jump_target,omitempty"`
}

// Chain names of the RouterOS raw table (/ip firewall raw). Raw rules run before
// connection tracking and before the filter chains; a raw drop decides the packet,
// a raw accept only leaves the raw table (the filter chains still apply).
const (
	ChainRawPrerouting = "raw/prerouting"
	ChainRawOutput     = "raw/output"
	RawChainPrefix     = "raw/"
	// ActionRawAccept is a raw `accept`/`notrack`: it ends the raw table but does not
	// allow anything, so it must never count as an accept rule.
	ActionRawAccept = "raw-accept"
	// ActionRawNotrack: the packet skips connection tracking (filter state "untracked").
	ActionRawNotrack = "raw-notrack"
)

// Raw reports whether the rule belongs to the RouterOS raw table.
func (p Policy) Raw() bool { return strings.HasPrefix(p.Chain, RawChainPrefix) }

// RawChain is the raw chain name of a raw rule ("prerouting", "output" or a user chain).
func (p Policy) RawChain() string { return strings.TrimPrefix(p.Chain, RawChainPrefix) }

// Narrowed reports whether the rule has match conditions beyond the
// normalized fields (it matches less than interface/address/service say).
func (p Policy) Narrowed() bool { return len(p.Conditions) > 0 }

// NewConnections reports whether the rule can match the first packet of a
// connection. A rule restricted to connection-state values without "new"
// (the classic "accept established,related,untracked") only passes replies
// and follow-ups of connections another rule already allowed.
func (p Policy) NewConnections() bool {
	for _, c := range p.Conditions {
		v, ok := strings.CutPrefix(c, "connection-state=")
		if !ok {
			continue
		}
		negated := strings.HasPrefix(v, "!")
		hasNew := slices.Contains(strings.Split(strings.TrimPrefix(v, "!"), ","), "new")
		// "!x,y" matches every state except x,y, so it includes new unless listed
		if negated == hasNew {
			return false
		}
	}
	return true
}

// Values of Policy.Family (empty means IPv4).
const (
	FamilyIPv6 = "ipv6"
	FamilyDual = "dual"
)

// IPv6Only reports whether the rule matches IPv6 traffic only. The analysis
// (paths, trace, audit) is IPv4 only, so such a rule must not be counted as an
// IPv4 allow.
// PolicyNum is a policy id as people know it from the config: FortiGate numbers
// policy and policy6 separately, so Rampart's id for an IPv6 rule is "v6-<n>".
// Every text shown to a person uses this; ids stay the keys in data and refs.
func PolicyNum(id string) string { return strings.TrimPrefix(id, "v6-") }

func (p Policy) IPv6Only() bool { return p.Family == FamilyIPv6 }

// MatchesIPv4 reports whether the rule can match IPv4 traffic.
func (p Policy) MatchesIPv4() bool { return p.Family != FamilyIPv6 }

// MatchesIPv6 reports whether the rule can match IPv6 traffic.
func (p Policy) MatchesIPv6() bool { return p.Family == FamilyIPv6 || p.Family == FamilyDual }

// FamilyCovers reports whether p's families include all families of o: a rule
// only shadows rules whose traffic families it matches as well.
func (p Policy) FamilyCovers(o Policy) bool {
	return (p.MatchesIPv4() || !o.MatchesIPv4()) && (p.MatchesIPv6() || !o.MatchesIPv6())
}

// Terminal reports whether the rule's action decides the packet (accept or
// deny). RouterOS jump, passthrough, log, fasttrack-connection, ... do not.
func (p Policy) Terminal() bool { return p.Action == "accept" || p.Action == "deny" }

// UserChain reports whether the rule lives in a user-defined chain (RouterOS
// chain=<custom>); such rules only run for packets a jump rule sends there, which
// the analysis does not follow.
func (p Policy) UserChain() bool {
	if p.Tunnel {
		return false // synthesized tunnel policies carry chain "ipsec"
	}
	switch p.Chain {
	case "", "forward", "input", "output", "ipsec", ChainRawPrerouting, ChainRawOutput:
		return false
	}
	return true
}

// NegatedCond builds the Conditions entry for an inverted match side
// ("source", "destination", "service"): the rule matches everything except
// what its fields list, which the normalized fields cannot express.
func NegatedCond(side string) string { return "negated=" + side }

// Negated reports whether any match side of the rule is inverted. The analysis
// cannot evaluate an inverted match, so paths and the accept-based audit checks
// leave such rules out and trace reports them as undecidable.
func (p Policy) Negated() bool {
	for _, c := range p.Conditions {
		if strings.HasPrefix(c, "negated=") {
			return true
		}
	}
	return false
}

// InternetService reports whether source or destination is a FortiGate
// Internet Service Database entry. Those addresses are not in the export, so the
// rule cannot be matched against an IP: paths skip it and trace calls it undecidable.
func (p Policy) InternetService() bool {
	return slices.Contains(p.Conditions, "internet-service=source") || slices.Contains(p.Conditions, "internet-service=destination")
}

type Flow struct {
	From       string   `json:"from"`
	To         string   `json:"to"`
	Policies   []string `json:"policies"`
	AllService bool     `json:"all_service"`
	BytesNum   float64  `json:"bytes_num"`
	Forward    *bool    `json:"forward,omitempty"` // mikrotik only, always present there
	Router     *bool    `json:"router,omitempty"`  // mikrotik only, always present there
}

// Address is one entry of the "addresses" map. Optional keys (interface,
// is_network, members, resolved) appear only for some kinds.
type Address struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`                // address | group | ippool | builtin | unknown
	Type      string   `json:"type"`                // ipmask | fqdn | group | ippool | interface-subnet | any | unknown
	Values    []string `json:"values,omitempty"`    // absent for groups (Python omits the key)
	Comment   *string  `json:"comment,omitempty"`   // present (maybe "") where the vendor sets it, absent for builtin/unknown/vip/pool
	Interface *string  `json:"interface,omitempty"` // fortigate address entries always have it (maybe ""), mikrotik only for interface-subnets
	IsNetwork *bool    `json:"is_network,omitempty"`
	Members   []string `json:"members,omitempty"`
	Resolved  []string `json:"resolved,omitempty"`
	UsedIn    []string `json:"used_in"`
	Zones     []string `json:"zones"`
}

// Service is one entry of the "services" map.
type Service struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"` // service | group | unknown
	Values   []string `json:"values"`
	Members  []string `json:"members,omitempty"`  // groups only
	Category *string  `json:"category,omitempty"` // present (maybe "") for defined services, absent for unknown
	UsedIn   []string `json:"used_in"`
}

type VPN struct {
	IPsec          []IPsec         `json:"ipsec"`
	SSL            SSL             `json:"ssl"`
	IPsecProposals []NamedSettings `json:"ipsec_proposals,omitempty"` // mikrotik only
	// Dialup lists client-to-site (remote access) IPsec: FortiGate dynamic /
	// mode-cfg phase1-interfaces, MikroTik mode-configs with their identities.
	// Display-only: like the rest of vpn.*, dialup does not join LinkSites.
	Dialup []IPsec `json:"dialup,omitempty"`
	// IPsecModeCfg lists FortiGate `config vpn ipsec mode-cfg` address pools.
	IPsecModeCfg []NamedSettings `json:"ipsec_modecfg,omitempty"` // fortigate only
	// Wireguard lists MikroTik `/interface wireguard` interfaces + peers.
	// Display-only: WireGuard tunnels do not join LinkSites (only IPsec phase 2
	// selectors are matched cross-site).
	Wireguard []Wireguard `json:"wireguard,omitempty"`
}

type NamedSettings struct {
	Name     string         `json:"name"`
	Settings map[string]any `json:"settings"`
}

type IPsec struct {
	Name     string          `json:"name"`
	Settings map[string]any  `json:"settings"`
	Phase2   []NamedSettings `json:"phase2"`
	Local    []Selector      `json:"local,omitempty"`  // fortigate only (phase 2 selector names)
	Remote   []Selector      `json:"remote,omitempty"` // fortigate only
	// Identities are MikroTik dialup clients (`/ip ipsec identity` entries
	// referencing a mode-config). Secret values are redacted by the parser.
	Identities []NamedSettings `json:"identities,omitempty"`
}

// Wireguard is one `/interface wireguard` interface with its peers.
// private-key / preshared-key values are redacted by the parser.
type Wireguard struct {
	Name     string          `json:"name"`
	Settings map[string]any  `json:"settings"`
	Peers    []WireguardPeer `json:"peers"`
}

type WireguardPeer struct {
	Name     string         `json:"name"` // comment, else public-key
	Settings map[string]any `json:"settings"`
}

type SSL struct {
	Settings  map[string]any   `json:"settings"`
	AuthRules []map[string]any `json:"auth_rules"`
	Portals   []NamedSettings  `json:"portals"`
}

// Selector is a named address selection (phase 2 selectors, tunnel links).
type Selector struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

// ---- cross-site analysis output (link_sites / compute_paths) ----

type LinkEnd struct {
	Site   string     `json:"site"`
	Tunnel string     `json:"tunnel"`
	Local  []Selector `json:"local"`
	Remote []Selector `json:"remote"`
}

type Link struct {
	A              LinkEnd `json:"a"`
	B              LinkEnd `json:"b"`
	SelectorsMatch bool    `json:"selectors_match"`
	// Mismatch says in one line what differs when the selectors do not mirror
	// each other (empty when they do).
	Mismatch string `json:"mismatch,omitempty"`
}

type NetLabel struct {
	CIDR  string   `json:"cidr"`
	Names []string `json:"names"`
}

type PolRef struct {
	Site     string   `json:"site"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Log      string   `json:"log"`
	Services []string `json:"services"`
	Bytes    *Maybe   `json:"bytes"` // key always present, null when unknown
}

type Path struct {
	FromSite string     `json:"from_site"`
	FromZone string     `json:"from_zone"`
	ToSite   string     `json:"to_site"`
	ToZone   string     `json:"to_zone"`
	Tunnel   string     `json:"tunnel"`
	Family   string     `json:"family,omitempty"` // "" = IPv4, "ipv6"
	Src      []NetLabel `json:"src"`
	Dst      []NetLabel `json:"dst"`
	Services []string   `json:"services"`
	Ports    string     `json:"ports"`
	Any      bool       `json:"any"`
	Unknown  bool       `json:"unknown"`
	Groups   []string   `json:"groups"`
	Out      PolRef     `json:"out"`
	In       PolRef     `json:"in"`
	Logged   bool       `json:"logged"`
}

type OneSided struct {
	Site      string `json:"site"`
	Policy    PolRef `json:"policy"`
	Direction string `json:"direction"`
	Family    string `json:"family,omitempty"` // "" = IPv4, "ipv6"
	Reason    string `json:"reason"`
}
