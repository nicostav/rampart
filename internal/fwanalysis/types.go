package fwanalysis

import (
	"net/netip"

	"fwreview/internal/model"
)

// Atom is a (proto, lo, hi) service tuple; proto "any" means any service.
// Python represents atoms as tuples ("tcp", 443, 443); a nil slice means
// "unknown" (Python None), an empty non-nil slice means "no ports".
type Atom struct {
	Proto string
	Lo    int
	Hi    int
}

// Resolved is one leaf of an address-group resolution: leaf name + the
// vendor's internal description (vendors type-assert it to their own type).
type Resolved struct {
	Name string
	Data any
}

// AddrCatalog is the address object catalogue in insertion order (Python dicts
// are ordered; map iteration in Go is not, and output order must be stable).
type AddrCatalog struct {
	Order []string
	M     map[string]model.Address
}

// Objects is the interface every vendor parser must provide for the
// analysis (port of the "Objects-like" contract in base.py).
type Objects interface {
	DescribeAddress(name string) any // vendor-internal address description (with nets)
	DescribeService(name string) model.Service
	Resolve(name string) []Resolved
	Nets(name string) []netip.Prefix
	ServiceAtoms(name string) ([]Atom, bool) // ok=false == Python None (unknown)
	Addr() AddrCatalog
}

// SubnetNets is a zone subnet with parsed prefixes (internal ctx only;
// the serialized zone subnet has only name+values).
type SubnetNets struct {
	Name   string         `json:"name"`
	Values []string       `json:"values"`
	Nets   []netip.Prefix `json:"-"`
}

// ZoneCtx is the per-zone internal context. Zone is the SAME *model.Zone that
// sits in Data.Zones — link_sites appends "Peer: ..." to Zone.Info and that
// must show up in the serialized JSON (the Python code shares the info list).
type ZoneCtx struct {
	Zone    *model.Zone
	Subnets []SubnetNets
}

// Tunnel is a named phase-2 selector pair (internal ctx only).
type Tunnel struct {
	Name        string
	Local       []netip.Prefix
	Remote      []netip.Prefix
	LocalNames  []model.Selector
	RemoteNames []model.Selector
}

// Ctx is the per-site internal context returned by a vendor's Build.
// Tunnels is a slice (not a map) to preserve the Python dict insertion order
// in link output. Raw is the vendor's parsed config tree (opaque; use the
// vendors.MtLookup / vendors.FgLookup helpers) — it exists so audit checks
// can inspect settings that are not part of the normalized model.
type Ctx struct {
	Obj      Objects
	Zones    map[string]*ZoneCtx
	Tunnels  []Tunnel
	Data     *model.Site
	Policies []model.Policy // non-implicit policies
	Raw      any            // *mtNode or *fgTree, see vendors lookup helpers
}

// TunnelByName returns the tunnel with the given name, or nil.
func (c *Ctx) TunnelByName(name string) *Tunnel {
	for i := range c.Tunnels {
		if c.Tunnels[i].Name == name {
			return &c.Tunnels[i]
		}
	}
	return nil
}

// SiteCtx pairs a site id with its internal context.
type SiteCtx struct {
	ID  string
	Ctx *Ctx
}

// nz returns a non-nil slice (Python [] serializes as [], Go nil as null).
func nz[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
