package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rampart/internal/server"
)

func testStore(t *testing.T) (*server.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := server.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, dir
}

func auditActions(t *testing.T, st *server.Store) []string {
	t.Helper()
	es, err := st.ListAudit(server.AuditFilter{All: true, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.User+":"+e.Action)
	}
	return out
}

func TestListUsers(t *testing.T) {
	st, _ := testStore(t)
	if _, err := st.CreateBootstrapAdmin("root", "h"); err != nil {
		t.Fatal(err)
	}
	st.CreateUser("bob", "h", false)
	var buf bytes.Buffer
	if err := listUsers(st, &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "root") || !strings.Contains(out, "system-admin,root") || !strings.Contains(out, "Default:tenant_admin") {
		t.Errorf("bootstrap admin line wrong:\n%s", out)
	}
	if !strings.Contains(out, "bob") {
		t.Errorf("bob missing:\n%s", out)
	}
	if strings.Contains(out, "scrypt") || strings.Contains(out, "pass") {
		t.Errorf("list-users must never print hashes:\n%s", out)
	}
}

func TestResetPassword(t *testing.T) {
	st, _ := testStore(t)
	u, _ := st.CreateUser("bob", "old-hash", false)
	st.CreateSession("tok", u.ID, time.Now().Add(time.Hour))

	if err := resetPassword(st, "bob", "short"); err == nil {
		t.Error("a 5-character password was accepted")
	}
	if err := resetPassword(st, "nobody", "long-enough-pw"); err == nil || !strings.Contains(err.Error(), "no such user") {
		t.Errorf("unknown user: %v", err)
	}
	if got, _ := st.SessionUser("tok"); got == nil {
		t.Fatal("failed attempts must not touch sessions")
	}

	if err := resetPassword(st, "bob", "long-enough-pw"); err != nil {
		t.Fatal(err)
	}
	got, _ := st.UserByName("bob")
	if got.PassHash == "old-hash" || !strings.HasPrefix(got.PassHash, "scrypt$") {
		t.Errorf("password hash not replaced: %q", got.PassHash)
	}
	if !got.MustChangePassword {
		t.Error("the user must be forced to choose their own password")
	}
	if s, _ := st.SessionUser("tok"); s != nil {
		t.Error("sessions survived the reset")
	}
	if acts := auditActions(t, st); len(acts) != 1 || acts[0] != "cli:cli-reset-password" {
		t.Errorf("audit = %v", acts)
	}
	for _, a := range auditActions(t, st) {
		if strings.Contains(a, "long-enough-pw") {
			t.Error("password in the audit log")
		}
	}
}

func TestSetSystemAdmin(t *testing.T) {
	st, _ := testStore(t)
	a, _ := st.CreateUser("a", "h", true)
	b, _ := st.CreateUser("b", "h", false)
	yes := true

	// the last active system admin cannot be revoked — through the CLI either
	if err := setSystemAdmin(st, "a", false); !errors.Is(err, server.ErrLastSystemAdmin) {
		t.Fatalf("revoking the last system admin: %v", err)
	}
	if err := setSystemAdmin(st, "nobody", true); err == nil {
		t.Error("unknown user accepted")
	}

	// granting also enables a disabled account (lock-out recovery)
	if err := st.SetUserFlags(b.ID, nil, &yes); err != nil {
		t.Fatal(err)
	}
	if err := setSystemAdmin(st, "b", true); err != nil {
		t.Fatal(err)
	}
	got, _ := st.UserByName("b")
	if !got.IsAdmin || got.Disabled {
		t.Errorf("b after grant: admin=%v disabled=%v", got.IsAdmin, got.Disabled)
	}
	// with two active admins revoking one is fine
	if err := setSystemAdmin(st, "a", false); err != nil {
		t.Errorf("revoke with another admin present: %v", err)
	}
	if got, _ := st.UserByName("a"); got.IsAdmin || got.ID != a.ID {
		t.Errorf("a still admin: %+v", got)
	}
	acts := auditActions(t, st)
	if len(acts) != 2 || acts[0] != "cli:cli-set-system-admin" {
		t.Errorf("audit = %v", acts)
	}
}

// the run* wrappers: flags, environment, exit codes (passwords never via argv)
func TestRunRecoveryCommands(t *testing.T) {
	st, dir := testStore(t)
	st.CreateUser("bob", "old-hash", false)
	st.CreateUser("adm", "h", true)
	st.Close() // the commands open the same database themselves

	t.Setenv("FW_NEW_PASSWORD", "")
	if c := runResetPassword([]string{"-name", "bob", "-data", dir}); c != 2 {
		t.Errorf("no FW_NEW_PASSWORD: exit %d, want 2", c)
	}
	t.Setenv("FW_NEW_PASSWORD", "recovered-pw-1")
	if c := runResetPassword([]string{"-data", dir}); c != 2 {
		t.Errorf("no -name: exit %d, want 2", c)
	}
	if c := runResetPassword([]string{"-name", "nobody", "-data", dir}); c != 1 {
		t.Errorf("unknown user: exit %d, want 1", c)
	}
	if c := runResetPassword([]string{"-name", "bob", "-data", dir}); c != 0 {
		t.Fatalf("reset: exit %d, want 0", c)
	}
	if c := runSetSystemAdmin([]string{"-data", dir}); c != 2 {
		t.Errorf("set-system-admin without -name: exit %d, want 2", c)
	}
	if c := runSetSystemAdmin([]string{"-name", "adm", "-off", "-data", dir}); c != 1 {
		t.Errorf("revoking the only system admin: exit %d, want 1", c)
	}
	if c := runSetSystemAdmin([]string{"-name", "bob", "-data", dir}); c != 0 {
		t.Errorf("grant: exit %d, want 0", c)
	}
	if c := runListUsers([]string{"-data", dir}); c != 0 {
		t.Errorf("list-users: exit %d, want 0", c)
	}
	if c := runResetPassword([]string{"-bogus-flag"}); c != 2 {
		t.Errorf("bad flag: exit %d, want 2", c)
	}

	// the changes are really in the database
	st2, err := server.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	bob, _ := st2.UserByName("bob")
	if bob.PassHash == "old-hash" || !bob.MustChangePassword || !bob.IsAdmin {
		t.Errorf("bob after the commands: %+v", bob)
	}
}

// a usage error must not create a data directory or database as a side effect
func TestRecoveryUsageErrorsLeaveNoDatabase(t *testing.T) {
	dir := t.TempDir() + "/typo-dir"
	t.Setenv("FW_NEW_PASSWORD", "")
	if c := runResetPassword([]string{"-name", "bob", "-data", dir}); c != 2 {
		t.Fatalf("exit %d, want 2", c)
	}
	if c := runSetSystemAdmin([]string{"-data", dir}); c != 2 {
		t.Fatalf("exit %d, want 2", c)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("a usage error created the data directory")
	}
}

// FW_DATA is the default for -data (the image sets it to /data), so the CLI
// commands run via `docker exec` need no flag; -data still wins.
func TestDataDirDefaultsToEnv(t *testing.T) {
	st, dir := testStore(t)
	st.CreateUser("adm", "h", true)
	st.Close()

	t.Setenv("FW_DATA", dir)
	if c := runListUsers(nil); c != 0 {
		t.Errorf("list-users with FW_DATA only: exit %d, want 0", c)
	}
	other := t.TempDir()
	if c := runListUsers([]string{"-data", other}); c != 0 {
		t.Errorf("list-users -data: exit %d, want 0", c)
	}
	if _, err := os.Stat(filepath.Join(other, "rampart.db")); err != nil {
		t.Errorf("-data must override FW_DATA: %v", err)
	}
}
