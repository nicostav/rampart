//go:build unix

package main

import "syscall"

// restrictUmask makes every file the process creates (database, WAL, uploads,
// temp files) private to its user.
func restrictUmask() { syscall.Umask(0o077) }
