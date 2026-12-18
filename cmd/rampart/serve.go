package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"rampart/internal/server"
)

// runServe starts the HTTP server.
func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", envOr("FW_ADDR", "127.0.0.1:8000"),
		"listen address (env FW_ADDR; use 0.0.0.0 only inside a container or behind a reverse proxy)")
	dataDir := fs.String("data", envOr("FW_DATA", "data"), "runtime data directory: SQLite db + uploads (env FW_DATA)")
	webDir := fs.String("web", "web", "directory with the static UI (index.html, static/)")
	proxies := fs.String("trusted-proxies", os.Getenv("FW_TRUSTED_PROXIES"),
		"comma-separated CIDRs/IPs of reverse proxies whose X-Forwarded-For is trusted (default: none; env FW_TRUSTED_PROXIES)")
	cookieSecure := fs.String("cookie-secure", envOr("FW_COOKIE_SECURE", "auto"),
		"Secure flag of the session cookie: auto (when the request is HTTPS), always or never (env FW_COOKIE_SECURE)")
	backupDir := fs.String("backup-dir", os.Getenv("FW_BACKUP_DIR"),
		"directory for scheduled backups; empty = scheduled backups off (env FW_BACKUP_DIR)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	trusted, err := server.ParseTrustedProxies(*proxies)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	cookieMode, err := server.ParseCookieSecure(*cookieSecure)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	restrictUmask()
	st, err := server.OpenStore(*dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer st.Close()
	// first start: auto-create the admin from the environment (docker run -e,
	// compose, ...) so no extra init-admin command is needed
	if n, err := st.UserCount(); err == nil && n > 0 && os.Getenv("FW_ADMIN_PASSWORD") != "" {
		fmt.Fprintln(os.Stderr, "[!] users already exist — FW_ADMIN_PASSWORD is ignored (only used on first start).")
		fmt.Fprintln(os.Stderr, "    To reset, remove the data volume and start again with FW_ADMIN_PASSWORD set.")
	}
	if n, err := st.UserCount(); err == nil && n == 0 {
		if pw := os.Getenv("FW_ADMIN_PASSWORD"); pw != "" {
			name := os.Getenv("FW_ADMIN_NAME")
			if name == "" {
				name = "admin"
			}
			if len(pw) < 8 {
				fmt.Fprintln(os.Stderr, "error: FW_ADMIN_PASSWORD must be at least 8 characters")
				return 1
			}
			hash, err := server.HashPassword(pw)
			if err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				return 1
			}
			if _, err := st.CreateBootstrapAdmin(name, hash); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				return 1
			}
			os.Unsetenv("FW_ADMIN_PASSWORD") // don't keep the plaintext in the process env
			fmt.Printf("[+] Created initial admin user %q from FW_ADMIN_PASSWORD\n", name)
		} else {
			fmt.Fprintln(os.Stderr, "[!] no users yet — set the FW_ADMIN_PASSWORD environment variable (e.g. docker run -e FW_ADMIN_PASSWORD=...);")
			fmt.Fprintf(os.Stderr, "    the admin is created automatically on first start. Manual alternative:\n")
			fmt.Fprintf(os.Stderr, "    FW_ADMIN_PASSWORD=... rampart init-admin -name admin -data %s\n", *dataDir)
		}
	}
	fmt.Printf("[+] rampart %s\n", version)
	srv := server.New(st, *webDir)
	srv.SetVersion(version)
	srv.SetTrustedProxies(trusted)
	srv.SetCookieSecure(cookieMode)
	srv.SetBackupDir(*backupDir)
	if cookieMode != server.CookieSecureAlways && len(trusted) == 0 {
		fmt.Fprintln(os.Stderr, "[!] serving plain HTTP: the session cookie is not Secure. Keep the port on loopback, or put a TLS proxy in front")
		fmt.Fprintln(os.Stderr, "    (FW_TRUSTED_PROXIES, optionally FW_COOKIE_SECURE=always); see docs/operations.md")
	}
	if err := srv.Run(*addr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// runInitAdmin creates the first admin user. Password comes from the
// FW_ADMIN_PASSWORD env var (never from argv, to keep it out of shell history).
func runInitAdmin(args []string) int {
	fs := flag.NewFlagSet("init-admin", flag.ContinueOnError)
	name := fs.String("name", "admin", "admin user name")
	dataDir := fs.String("data", envOr("FW_DATA", "data"), "runtime data directory (env FW_DATA)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pw := os.Getenv("FW_ADMIN_PASSWORD")
	if pw == "" {
		fmt.Fprintln(os.Stderr, "error: set FW_ADMIN_PASSWORD env var (password is not read from argv)")
		return 2
	}
	if len(pw) < 8 {
		fmt.Fprintln(os.Stderr, "error: FW_ADMIN_PASSWORD must be at least 8 characters")
		return 2
	}
	restrictUmask()
	st, err := server.OpenStore(*dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer st.Close()
	if n, _ := st.UserCount(); n > 0 {
		fmt.Fprintln(os.Stderr, "error: users already exist — init-admin only bootstraps the first one")
		return 1
	}
	if existing, _ := st.UserByName(strings.TrimSpace(*name)); existing != nil {
		fmt.Fprintln(os.Stderr, "error: user already exists")
		return 1
	}
	hash, err := server.HashPassword(pw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	u, err := st.CreateBootstrapAdmin(strings.TrimSpace(*name), hash)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("[+] Admin user %q created in %s\n", u.Name, *dataDir)
	return 0
}
