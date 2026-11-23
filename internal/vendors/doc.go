// Package vendors is the Go port of the Python vendor registry
// (vendors/__init__.py): each vendor module exposes
//
//	Build(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error)
//	Sniff(text string) bool
//
// and registers itself via Register. Vendor parsers themselves are ported in
// phase 2 (fortigate.go, mikrotik.go).
package vendors
