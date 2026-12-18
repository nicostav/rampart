package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func at(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04", s, time.UTC)
	if err != nil {
		panic(err)
	}
	return t
}

func TestBackupDueAt(t *testing.T) {
	daily := BackupConfig{Interval: backupIntervalDaily, Time: "03:00", Keep: 7}
	weekly := BackupConfig{Interval: backupIntervalWeekly, Time: "03:00", Weekday: 1, Keep: 7} // Monday
	six := BackupConfig{Interval: backupIntervalSixHours, Time: "03:00", Keep: 7}
	// 2026-01-05 is a Monday
	cases := []struct {
		name      string
		cfg       BackupConfig
		last, now string
		want      string // "" = due now
	}{
		{"never ran", daily, "", "2026-01-05 10:00", ""},
		{"6h not yet", six, "2026-01-05 08:00", "2026-01-05 10:00", "2026-01-05 14:00"},
		{"6h overdue", six, "2026-01-05 01:00", "2026-01-05 10:00", "2026-01-05 07:00"},
		{"daily done today", daily, "2026-01-05 03:01", "2026-01-05 10:00", "2026-01-06 03:00"},
		{"daily before slot, done yesterday", daily, "2026-01-04 03:01", "2026-01-05 02:00", "2026-01-05 03:00"},
		{"daily missed (down since)", daily, "2026-01-02 03:01", "2026-01-05 10:00", "2026-01-05 03:00"},
		{"weekly done this week", weekly, "2026-01-05 03:01", "2026-01-07 12:00", "2026-01-12 03:00"},
		{"weekly last week", weekly, "2025-12-29 03:01", "2026-01-05 10:00", "2026-01-05 03:00"},
		{"weekly before slot on slot day", weekly, "2025-12-29 03:01", "2026-01-05 02:00", "2026-01-05 03:00"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var last time.Time
			if c.last != "" {
				last = at(c.last)
			}
			now := at(c.now)
			want := now
			if c.want != "" {
				want = at(c.want)
			}
			if got := c.cfg.DueAt(last, now); !got.Equal(want) {
				t.Errorf("DueAt = %v, want %v", got, want)
			}
		})
	}
}

func TestBackupConfigValidate(t *testing.T) {
	ok := DefaultBackupConfig()
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*BackupConfig){
		"interval zero": func(c *BackupConfig) { c.Interval = "0" },
		"interval 1m":   func(c *BackupConfig) { c.Interval = "1m" },
		"bad time":      func(c *BackupConfig) { c.Time = "25:00" },
		"weekday":       func(c *BackupConfig) { c.Weekday = 7 },
		"keep zero":     func(c *BackupConfig) { c.Keep = 0 },
		"keep huge":     func(c *BackupConfig) { c.Keep = 100000 },
	} {
		c := ok
		mod(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPruneBackupArchives(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 5; i++ {
		p := filepath.Join(dir, fmt.Sprintf("%s%d%s", backupFilePrefix, i, backupFileSuffix))
		os.WriteFile(p, []byte("x"), 0o600)
		os.Chtimes(p, base.Add(time.Duration(i)*time.Minute), base.Add(time.Duration(i)*time.Minute))
	}
	other := filepath.Join(dir, "keep-me.txt")
	os.WriteFile(other, []byte("x"), 0o600)
	n, err := pruneBackupArchives(dir, 2)
	if err != nil || n != 3 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	got, _ := listBackupArchives(dir)
	if len(got) != 2 || got[0].Name != backupFilePrefix+"4"+backupFileSuffix || got[1].Name != backupFilePrefix+"3"+backupFileSuffix {
		t.Fatalf("left: %+v", got)
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("unrelated file removed")
	}
	if _, err := pruneBackupArchives(dir, 0); err == nil {
		t.Error("keep 0 accepted")
	}
}

func TestCleanBackupLeftovers(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".backup-123.partial"), []byte("x"), 0o600)
	os.MkdirAll(filepath.Join(dir, ".backup-work-9"), 0o700)
	keep := filepath.Join(dir, backupFilePrefix+"x"+backupFileSuffix)
	os.WriteFile(keep, []byte("x"), 0o600)
	cleanBackupLeftovers(dir)
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != filepath.Base(keep) {
		t.Fatalf("left: %v", ents)
	}
}

// the scheduler: runs when due, not after a restart, retries only after a pause,
// prunes only after success
func TestBackupTick(t *testing.T) {
	srv, st, _ := newTestServer(t)
	out := t.TempDir()
	srv.SetBackupDir(out)
	clock := at("2026-01-05 10:00")
	srv.backup.clock = func() time.Time { return clock }

	off := DefaultBackupConfig()
	off.Enabled = false
	if err := st.SetBackupConfig(off); err != nil {
		t.Fatal(err)
	}
	if srv.backupTick() {
		t.Fatal("ran while disabled")
	}
	cfg := DefaultBackupConfig()
	cfg.Keep = 2
	if err := st.SetBackupConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if !srv.backupTick() {
		t.Fatal("first run not started")
	}
	if srv.backupTick() {
		t.Fatal("ran again right after success")
	}
	status, _ := st.BackupStatus()
	if status.LastName == "" || status.Failures != 0 || !status.LastSuccess.Equal(clock) {
		t.Fatalf("status = %+v", status)
	}

	// a "restart" (same stored status) next day before the slot: nothing due
	clock = at("2026-01-06 02:00")
	if srv.backupTick() {
		t.Fatal("ran before the next slot")
	}
	for _, d := range []string{"2026-01-06 03:05", "2026-01-07 03:05", "2026-01-08 03:05"} {
		clock = at(d)
		if !srv.backupTick() {
			t.Fatalf("no run at %s", d)
		}
	}
	if got, _ := listBackupArchives(out); len(got) != 2 {
		t.Fatalf("archives = %d, want 2 (keep)", len(got))
	}

	// failure: the target disappears behind a file
	blocker := filepath.Join(t.TempDir(), "f")
	os.WriteFile(blocker, []byte("x"), 0o600)
	srv.SetBackupDir(filepath.Join(blocker, "sub"))
	clock = at("2026-01-09 03:05")
	if !srv.backupTick() {
		t.Fatal("due run not attempted")
	}
	status, _ = st.BackupStatus()
	if status.Failures != 1 || status.LastError == "" {
		t.Fatalf("status = %+v", status)
	}
	clock = clock.Add(10 * time.Minute)
	if srv.backupTick() {
		t.Fatal("retried within the pause")
	}
	clock = clock.Add(backupRetryAfter)
	if !srv.backupTick() {
		t.Fatal("no retry after the pause")
	}
	if st2, _ := st.BackupStatus(); st2.Failures != 2 {
		t.Fatalf("failures = %d", st2.Failures)
	}
	// the earlier archives survive failures
	if got, _ := listBackupArchives(out); len(got) != 2 {
		t.Fatalf("archives after failure = %d", len(got))
	}
	var n int
	st.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action IN ('backup-ok','backup-failed')").Scan(&n)
	if n != 6 {
		t.Errorf("audit rows = %d, want 6", n)
	}
}

func adminClient(t *testing.T, base string) *client {
	c := &client{t: t, base: base, jar: map[string]string{}}
	if code, raw, _ := c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, ""); code != 200 {
		t.Fatalf("login = %d %s", code, raw)
	}
	return c
}

func TestBackupAPIAuthorization(t *testing.T) {
	srv, st, ts := newTestServer(t)
	srv.SetBackupDir(t.TempDir())
	hash, _ := HashPassword("pw-pw-pw-pw")
	dflt := tenantByName(t, st, "Default")
	login := func(name string, role string) *client {
		u, err := st.CreateUser(name, hash, false)
		if err != nil {
			t.Fatal(err)
		}
		if role != "" {
			st.SetMember(dflt.ID, u.ID, role)
		}
		c := &client{t: t, base: ts.URL, jar: map[string]string{}}
		if code, raw, _ := c.do("POST", "/api/login", map[string]string{"name": name, "password": "pw-pw-pw-pw"}, ""); code != 200 {
			t.Fatalf("login %s = %d %s", name, code, raw)
		}
		return c
	}
	callers := map[string]*client{
		"tenantadmin": login("ta", RoleTenantAdmin),
		"editor":      login("ed", RoleEditor),
		"viewer":      login("vw", RoleViewer),
		"outsider":    login("out", ""),
	}
	anon := &client{t: t, base: ts.URL, jar: map[string]string{}}
	reqs := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/admin/backup", nil},
		{"PUT", "/api/admin/backup", map[string]any{"keep": 1}},
		{"GET", "/api/admin/backups", nil},
		{"POST", "/api/admin/backups", nil},
	}
	for _, r := range reqs {
		if code, _, _ := anon.do(r.method, r.path, r.body, ""); code != http.StatusUnauthorized {
			t.Errorf("anonymous %s %s = %d, want 401", r.method, r.path, code)
		}
		for name, c := range callers {
			if code, _, _ := c.do(r.method, r.path, r.body, ""); code != http.StatusForbidden {
				t.Errorf("%s %s %s = %d, want 403", name, r.method, r.path, code)
			}
		}
	}
	if cfg, _ := st.BackupConfig(); cfg.Keep != backupDefaultKeep {
		t.Error("a forbidden PUT changed the settings")
	}
	if status, _ := st.BackupStatus(); !status.LastAttempt.IsZero() {
		t.Error("a forbidden POST started a backup")
	}
}

func TestBackupAPIFlow(t *testing.T) {
	srv, st, ts := newTestServer(t)
	c := adminClient(t, ts.URL)

	var v backupStatusView
	get := func() {
		code, raw, _ := c.do("GET", "/api/admin/backup", nil, "")
		if code != 200 {
			t.Fatalf("GET = %d %s", code, raw)
		}
		v = backupStatusView{}
		json.Unmarshal(raw, &v)
	}
	get()
	if v.Configured || !v.Settings.Enabled || v.Settings.Keep != backupDefaultKeep {
		t.Fatalf("initial view = %+v", v)
	}
	// without FW_BACKUP_DIR: switching on and running are refused
	if code, _, _ := c.do("PUT", "/api/admin/backup", map[string]any{"enabled": false}, ""); code != 200 {
		t.Fatalf("disable = %d", code)
	}
	if code, _, _ := c.do("PUT", "/api/admin/backup", map[string]any{"enabled": true}, ""); code != http.StatusConflict {
		t.Errorf("enable without dir = %d, want 409", code)
	}
	if code, _, _ := c.do("POST", "/api/admin/backups", nil, ""); code != http.StatusConflict {
		t.Errorf("run without dir = %d, want 409", code)
	}

	dir := t.TempDir()
	srv.SetBackupDir(dir)
	for name, body := range map[string]map[string]any{
		"interval":  {"interval": "0"},
		"keep zero": {"keep": 0},
		"keep big":  {"keep": 99999},
		"time":      {"time": "7pm"},
	} {
		if code, _, _ := c.do("PUT", "/api/admin/backup", body, ""); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, code)
		}
	}
	if code, raw, _ := c.do("PUT", "/api/admin/backup", map[string]any{"enabled": true, "interval": "6h", "keep": 3}, ""); code != 200 {
		t.Fatalf("PUT = %d %s", code, raw)
	}
	get()
	if !v.Configured || !v.Settings.Enabled || v.Settings.Interval != "6h" || v.Settings.Keep != 3 || v.Settings.Time != "03:00" || v.NextRun == nil {
		t.Fatalf("view after PUT = %+v", v)
	}

	if code, raw, _ := c.do("POST", "/api/admin/backups", nil, ""); code != http.StatusAccepted {
		t.Fatalf("run = %d %s", code, raw)
	}
	srv.backup.wg.Wait()
	get()
	if v.Running || v.Status.LastName == "" || v.Status.Failures != 0 {
		t.Fatalf("status after run = %+v", v)
	}
	// too fast
	if code, _, _ := c.do("POST", "/api/admin/backups", nil, ""); code != http.StatusTooManyRequests {
		t.Errorf("second run at once = %d, want 429", code)
	}

	code, raw, _ := c.do("GET", "/api/admin/backups", nil, "")
	var list []BackupFile
	json.Unmarshal(raw, &list)
	if code != 200 || len(list) != 1 || list[0].Name != v.Status.LastName || list[0].Size != v.Status.LastSize {
		t.Fatalf("list = %d %s", code, raw)
	}
	var n int
	st.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action = 'backup-settings'").Scan(&n)
	if n != 2 {
		t.Errorf("backup-settings audit rows = %d, want 2", n)
	}
}
