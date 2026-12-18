//go:build !unix

package server

// SameFilesystem cannot tell on this platform; it reports "different" so no
// warning is shown.
func SameFilesystem(a, b string) (bool, error) { return false, nil }
