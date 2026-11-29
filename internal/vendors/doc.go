// Package vendors is the Go port of the Python vendor registry
// (vendors/__init__.py): each vendor module exposes
//
//	Build(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error)
//	Sniff(text string) bool
//
// and registers itself via Register. Vendor parsers themselves live in
// fortigate.go/fortigate_build.go, mikrotik.go/mikrotik_build.go and
// bsd.go/bsd_build.go (pfSense + OPNsense share one XML config format) and
// panos.go/panos_build.go (Palo Alto PAN-OS XML export).
package vendors
