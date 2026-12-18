//go:build unix

package server

import (
	"os"
	"syscall"
)

// SameFilesystem reports whether a and b are on the same device (both must
// exist). A backup on the data's own filesystem does not survive its failure.
func SameFilesystem(a, b string) (bool, error) {
	ia, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	sa, oka := ia.Sys().(*syscall.Stat_t)
	sb, okb := ib.Sys().(*syscall.Stat_t)
	if !oka || !okb {
		return false, nil
	}
	return sa.Dev == sb.Dev, nil
}
