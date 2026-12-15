package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"rampart/internal/server"
)

// Recovery commands for operators with access to the data volume — for when
// the web UI cannot be used (locked-out or forgotten admin). They go through the
// same store transactions as the API, so the "last active system admin" rule
// holds here too, and every change is written to the audit log as user "cli".
//
//	rampart list-users        -data DIR
//	rampart reset-password    -name NAME -data DIR     (new password in FW_NEW_PASSWORD)
//	rampart set-system-admin  -name NAME [-off] -data DIR

// listUsers prints one line per account: name, flags, memberships.
func listUsers(st *server.Store, w io.Writer) error {
	users, err := st.ListUsers()
	if err != nil {
		return err
	}
	for _, u := range users {
		var flags []string
		if u.SystemAdmin {
			flags = append(flags, "system-admin")
		}
		if u.Root {
			flags = append(flags, "root")
		}
		if u.Disabled {
			flags = append(flags, "disabled")
		}
		if u.MustChangePassword {
			flags = append(flags, "must-change-password")
		}
		var ts []string
		for _, t := range u.Tenants {
			ts = append(ts, t.Name+":"+t.Role)
		}
		fmt.Fprintf(w, "%-24s %-40s %s\n", u.Name, strings.Join(flags, ","), strings.Join(ts, " "))
	}
	return nil
}

// resetPassword sets a new password, signs the user out everywhere and makes
// them choose their own at the next sign-in. The account is not re-enabled.
func resetPassword(st *server.Store, name, password string) error {
	if !server.ValidPassword(password) {
		return errors.New("the new password must be 8-256 characters")
	}
	u, err := st.UserByName(name)
	if err != nil {
		return err
	}
	if u == nil {
		return fmt.Errorf("no such user %q (see: rampart list-users)", name)
	}
	hash, err := server.HashPassword(password)
	if err != nil {
		return err
	}
	if err := st.SetPassword(u.ID, hash, true, ""); err != nil {
		return err
	}
	st.Audit("cli", "cli-reset-password", u.Name)
	return nil
}

// setSystemAdmin grants (on) or revokes the system admin role. Granting also
// enables the account — a disabled admin helps nobody — which is how a locked-out
// installation is recovered. Revoking the last active system admin is refused.
func setSystemAdmin(st *server.Store, name string, on bool) error {
	u, err := st.UserByName(name)
	if err != nil {
		return err
	}
	if u == nil {
		return fmt.Errorf("no such user %q (see: rampart list-users)", name)
	}
	var disabled *bool
	if on {
		off := false
		disabled = &off
	}
	if err := st.SetUserFlags(u.ID, &on, disabled); err != nil {
		return err
	}
	st.Audit("cli", "cli-set-system-admin", fmt.Sprintf("%s system_admin=%t", u.Name, on))
	return nil
}

// openForUsers parses the flags, lets check reject bad arguments (a non-empty
// message = usage error, exit 2) and only then opens the store the way
// init-admin does (private file modes) — opening creates the data directory and
// database, which a typo in -data or a missing argument must not leave behind.
func openForUsers(cmd string, args []string, extra func(*flag.FlagSet), check func() string) (*server.Store, int) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	dataDir := fs.String("data", envOr("FW_DATA", "data"), "runtime data directory (env FW_DATA)")
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return nil, 2
	}
	if check != nil {
		if msg := check(); msg != "" {
			fmt.Fprintln(os.Stderr, "error:", msg)
			return nil, 2
		}
	}
	restrictUmask()
	st, err := server.OpenStore(*dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return nil, 1
	}
	return st, 0
}

func runListUsers(args []string) int {
	st, code := openForUsers("list-users", args, nil, nil)
	if st == nil {
		return code
	}
	defer st.Close()
	if err := listUsers(st, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func runResetPassword(args []string) int {
	var name *string
	pw := os.Getenv("FW_NEW_PASSWORD") // never from argv: keeps it out of shell history and `ps`
	st, code := openForUsers("reset-password", args, func(fs *flag.FlagSet) {
		name = fs.String("name", "", "user name")
	}, func() string {
		if *name == "" || pw == "" {
			return "-name and the FW_NEW_PASSWORD environment variable are required"
		}
		return ""
	})
	if st == nil {
		return code
	}
	defer st.Close()
	if err := resetPassword(st, strings.TrimSpace(*name), pw); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("[+] Password of %q reset; all sessions revoked; the user must choose a new password at the next sign-in\n", *name)
	return 0
}

func runSetSystemAdmin(args []string) int {
	var name *string
	var off *bool
	st, code := openForUsers("set-system-admin", args, func(fs *flag.FlagSet) {
		name = fs.String("name", "", "user name")
		off = fs.Bool("off", false, "revoke the system admin role instead of granting it")
	}, func() string {
		if *name == "" {
			return "-name is required"
		}
		return ""
	})
	if st == nil {
		return code
	}
	defer st.Close()
	if err := setSystemAdmin(st, strings.TrimSpace(*name), !*off); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if *off {
		fmt.Printf("[+] %q is no longer a system admin\n", *name)
	} else {
		fmt.Printf("[+] %q is now an active system admin\n", *name)
	}
	return 0
}
