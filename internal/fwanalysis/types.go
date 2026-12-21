package fwanalysis

import (
	"net/netip"
	"slices"

	"rampart/internal/model"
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
	Name string
	// Phase1 is the name of the vpn.ipsec entry (phase 1 / peer) this tunnel
	// belongs to, when the vendor has one (the tunnel may be named after a zone)
	Phase1      string
	Local       []netip.Prefix
	Remote      []netip.Prefix
	LocalNames  []model.Selector
	RemoteNames []model.Selector
	// LocalAddrs / RemoteAddrs are the IKE endpoint addresses of this
	// firewall and of its peer, when the config states them as IP addresses
	// (hostnames, "any" and dynamic peers leave them empty = unknown). The
	// linker uses them only to reject pairs whose selectors do not mirror
	// each other and whose endpoints disagree (see endpointsConflict).
	LocalAddrs  []netip.Addr
	RemoteAddrs []netip.Addr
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

// CloneForLinking returns a copy of the context whose zones can be modified
// by LinkSites (which appends "Peer: …" lines to Zone.Info) without touching
// the original. Everything else is shared and must be treated as read-only.
// Use it whenever linking cached per-firewall contexts: LinkSites mutates the
// zones it is given, so linking the cached originals accumulated duplicate
// info lines on every call and raced with concurrent readers of the cache.
func (c *Ctx) CloneForLinking() *Ctx {
	out := *c
	remap := make(map[*model.Zone]*model.Zone)
	clone := func(z *model.Zone) *model.Zone {
		if z == nil {
			return nil
		}
		if n, ok := remap[z]; ok {
			return n
		}
		n := *z
		n.Info = slices.Clone(z.Info)
		remap[z] = &n
		return &n
	}
	if c.Data != nil {
		d := *c.Data
		d.Zones = make([]*model.Zone, len(c.Data.Zones))
		for i, z := range c.Data.Zones {
			d.Zones[i] = clone(z)
		}
		out.Data = &d
	}
	out.Zones = make(map[string]*ZoneCtx, len(c.Zones))
	for name, zc := range c.Zones {
		if zc == nil {
			out.Zones[name] = nil
			continue
		}
		z := *zc
		z.Zone = clone(zc.Zone)
		out.Zones[name] = &z
	}
	return &out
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
