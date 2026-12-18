package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"rampart/internal/server"
)

// Backup and restore of the complete state (database + uploads), see
// internal/server/backup.go for the archive layout.
//
//	rampart backup  [-dir DIR] [-data DIR]            (DIR defaults to FW_BACKUP_DIR)
//	rampart restore [-force] [-data DIR] ARCHIVE      (server must be stopped)

func runBackup(args []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("FW_DATA", "data"), "runtime data directory (env FW_DATA)")
	dir := fs.String("dir", os.Getenv("FW_BACKUP_DIR"), "directory that receives the archive (env FW_BACKUP_DIR)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "error: no backup directory: set -dir or FW_BACKUP_DIR")
		return 2
	}
	restrictUmask()
	st, err := server.OpenStore(*dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer st.Close()
	if same, err := server.SameFilesystem(*dir, *dataDir); err == nil && same {
		fmt.Fprintln(os.Stderr, "warning: the backup directory is on the same filesystem as the data directory; it does not protect against loss of that disk")
	}
	res, err := st.Backup(*dir, version)
	if err != nil {
		st.Audit("cli", "backup-failed", err.Error())
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	st.Audit("cli", "backup-ok", res.Path)
	fmt.Printf("backup written: %s (%d bytes, %d uploaded files)\n", res.Path, res.Size, len(res.Manifest.Files))
	for _, s := range res.Skipped {
		fmt.Fprintln(os.Stderr, "warning: skipped", s)
	}
	return 0
}

func runRestore(args []string) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("FW_DATA", "data"), "runtime data directory (env FW_DATA)")
	force := fs.Bool("force", false, "move existing data aside (to pre-restore-<time>) and restore anyway")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: rampart restore [-force] [-data DIR] ARCHIVE")
		return 2
	}
	restrictUmask()
	res, err := server.RestoreBackup(*dataDir, fs.Arg(0), *force)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if errors.Is(err, server.ErrRestoreTargetExists) {
			return 2
		}
		return 1
	}
	fmt.Printf("restored backup from %s (app %s, schema %d, %d uploaded files)\n",
		res.Manifest.Created, res.Manifest.AppVersion, res.Manifest.SchemaVersion, len(res.Manifest.Files))
	if res.PreviousDir != "" {
		fmt.Println("previous data moved to", res.PreviousDir)
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	return 0
}
