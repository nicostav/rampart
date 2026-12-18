package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Scheduled backups. The location comes only from the environment
// (FW_BACKUP_DIR, SetBackupDir); the settings below live in the database and
// are changed by system admins at runtime. Times are in the server's local time
// zone (TZ).

const (
	settingBackupConfig = "backup.config"
	settingBackupStatus = "backup.status"

	backupIntervalSixHours = "6h"
	backupIntervalDaily    = "daily"
	backupIntervalWeekly   = "weekly"

	backupMaxKeep      = 365
	backupDefaultKeep  = 7
	backupRetryAfter   = time.Hour        // wait after a failed run before the scheduler tries again
	backupManualGap    = 10 * time.Second // minimum distance between two manual runs
	backupTickEvery    = time.Minute
	backupFailureAlert = 3 // consecutive failures after which the panel shows a banner
)

// BackupConfig is the admin-editable schedule.
type BackupConfig struct {
	Enabled  bool   `json:"enabled"`
	Interval string `json:"interval"` // 6h | daily | weekly
	Time     string `json:"time"`     // HH:MM, daily and weekly
	Weekday  int    `json:"weekday"`  // 0 = Sunday .. 6, weekly
	Keep     int    `json:"keep"`     // archives kept
}

// DefaultBackupConfig is what a fresh installation starts with (on: it runs as soon as FW_BACKUP_DIR is set).
func DefaultBackupConfig() BackupConfig {
	return BackupConfig{Enabled: true, Interval: backupIntervalDaily, Time: "03:00", Weekday: 0, Keep: backupDefaultKeep}
}

// Validate checks the values an admin may set.
func (c BackupConfig) Validate() error {
	switch c.Interval {
	case backupIntervalSixHours, backupIntervalDaily, backupIntervalWeekly:
	default:
		return errors.New("interval must be 6h, daily or weekly")
	}
	if _, _, err := parseClock(c.Time); err != nil {
		return err
	}
	if c.Weekday < 0 || c.Weekday > 6 {
		return errors.New("weekday must be 0 (Sunday) to 6 (Saturday)")
	}
	if c.Keep < 1 || c.Keep > backupMaxKeep {
		return fmt.Errorf("keep must be between 1 and %d", backupMaxKeep)
	}
	return nil
}

func parseClock(v string) (h, m int, err error) {
	t, err := time.Parse("15:04", v)
	if err != nil {
		return 0, 0, errors.New("time must be HH:MM")
	}
	return t.Hour(), t.Minute(), nil
}

// BackupStatus is the outcome of the last runs, persisted so it survives restarts.
type BackupStatus struct {
	LastSuccess   time.Time `json:"last_success,omitempty"`
	LastName      string    `json:"last_name,omitempty"`
	LastSize      int64     `json:"last_size,omitempty"`
	LastAttempt   time.Time `json:"last_attempt,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	LastErrorTime time.Time `json:"last_error_time,omitempty"`
	Failures      int       `json:"failures"` // consecutive
}

// DueAt returns when the next run is due given the last successful backup. A
// time at or before now means a run is due (overdue after downtime: one run,
// not one per missed slot). Without a previous success the first run is due
// at once.
func (c BackupConfig) DueAt(last, now time.Time) time.Time {
	if last.IsZero() {
		return now
	}
	if c.Interval == backupIntervalSixHours {
		return last.Add(6 * time.Hour)
	}
	h, m, _ := parseClock(c.Time)
	loc := now.Location()
	n := now.In(loc)
	slot := time.Date(n.Year(), n.Month(), n.Day(), h, m, 0, 0, loc)
	step := 1
	if c.Interval == backupIntervalWeekly {
		step = 7
		slot = slot.AddDate(0, 0, -((int(n.Weekday()) - c.Weekday + 7) % 7))
	}
	if slot.After(n) {
		slot = slot.AddDate(0, 0, -step)
	}
	if last.Before(slot) {
		return slot // the latest slot passed without a backup after it
	}
	return slot.AddDate(0, 0, step)
}

// ---- store ----

// GetSetting returns a stored setting; ok is false when it was never set.
func (s *Store) GetSetting(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// SetSetting stores a setting.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

func (s *Store) loadJSONSetting(key string, v any) error {
	raw, ok, err := s.GetSetting(key)
	if err != nil || !ok {
		return err
	}
	return json.Unmarshal([]byte(raw), v)
}

func (s *Store) saveJSONSetting(key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.SetSetting(key, string(raw))
}

// BackupConfig returns the saved schedule (defaults when never saved). A saved
// value that no longer validates falls back to the defaults, disabled.
func (s *Store) BackupConfig() (BackupConfig, error) {
	c := DefaultBackupConfig()
	if err := s.loadJSONSetting(settingBackupConfig, &c); err != nil {
		return DefaultBackupConfig(), err
	}
	if c.Validate() != nil {
		return DefaultBackupConfig(), nil
	}
	return c, nil
}

// SetBackupConfig validates and saves the schedule.
func (s *Store) SetBackupConfig(c BackupConfig) error {
	if err := c.Validate(); err != nil {
		return err
	}
	return s.saveJSONSetting(settingBackupConfig, c)
}

// BackupStatus returns the persisted outcome of the last runs.
func (s *Store) BackupStatus() (BackupStatus, error) {
	var st BackupStatus
	err := s.loadJSONSetting(settingBackupStatus, &st)
	return st, err
}

// ---- scheduler ----

// backupState is the in-memory part of the scheduler.
type backupState struct {
	mu      sync.Mutex // guards the fields below
	dir     string     // FW_BACKUP_DIR; empty = feature off
	running bool
	wg      sync.WaitGroup   // manual runs started by the API
	clock   func() time.Time // nil = time.Now (tests inject one)
}

// SetBackupDir sets the backup location (from FW_BACKUP_DIR). Empty turns the
// feature off. Call it before serving.
func (s *Server) SetBackupDir(dir string) {
	s.backup.mu.Lock()
	defer s.backup.mu.Unlock()
	s.backup.dir = dir
}

func (s *Server) backupDir() string {
	s.backup.mu.Lock()
	defer s.backup.mu.Unlock()
	return s.backup.dir
}

func (s *Server) backupNow() time.Time {
	if s.backup.clock != nil {
		return s.backup.clock()
	}
	return time.Now()
}

func (s *Server) backupRunning() bool {
	s.backup.mu.Lock()
	defer s.backup.mu.Unlock()
	return s.backup.running
}

var errBackupRunning = errors.New("a backup is already running")
var errBackupOff = errors.New("backups are off: FW_BACKUP_DIR is not set")

// runBackup performs one backup (synchronously), records the outcome in the
// status, the audit log and the server log, and prunes old archives after a
// success. user is the audit actor ("system" for the scheduler).
func (s *Server) runBackup(user string) error {
	s.backup.mu.Lock()
	dir := s.backup.dir
	if dir == "" {
		s.backup.mu.Unlock()
		return errBackupOff
	}
	if s.backup.running {
		s.backup.mu.Unlock()
		return errBackupRunning
	}
	s.backup.running = true
	s.backup.mu.Unlock()
	defer func() {
		s.backup.mu.Lock()
		s.backup.running = false
		s.backup.mu.Unlock()
	}()

	cfg, _ := s.Store.BackupConfig()
	st, _ := s.Store.BackupStatus()
	start := s.backupNow()
	st.LastAttempt = start
	res, err := s.Store.Backup(dir, s.version)
	if err != nil {
		st.Failures++
		st.LastError, st.LastErrorTime = err.Error(), start
		s.Store.Audit(user, "backup-failed", err.Error())
		log.Printf("[!] backup failed: %v", err)
	} else {
		st.Failures, st.LastError = 0, ""
		st.LastErrorTime = time.Time{}
		st.LastSuccess, st.LastName, st.LastSize = s.backupNow(), filepath.Base(res.Path), res.Size
		s.Store.Audit(user, "backup-ok", fmt.Sprintf("%s (%d bytes, %d files)", st.LastName, res.Size, len(res.Manifest.Files)))
		log.Printf("[+] backup written: %s", res.Path)
		for _, sk := range res.Skipped {
			log.Printf("[!] backup skipped %s", sk)
		}
		if n, perr := pruneBackupArchives(dir, cfg.Keep); perr != nil {
			log.Printf("[!] pruning old backups: %v", perr)
		} else if n > 0 {
			log.Printf("[+] removed %d old backup(s)", n)
		}
	}
	if serr := s.Store.saveJSONSetting(settingBackupStatus, st); serr != nil {
		log.Printf("[!] saving backup status: %v", serr)
	}
	return err
}

// backupTick starts a run when one is due. It returns whether it ran one.
func (s *Server) backupTick() bool {
	if s.backupDir() == "" || s.backupRunning() {
		return false
	}
	cfg, err := s.Store.BackupConfig()
	if err != nil || !cfg.Enabled {
		return false
	}
	st, err := s.Store.BackupStatus()
	if err != nil {
		return false
	}
	now := s.backupNow()
	if cfg.DueAt(st.LastSuccess, now).After(now) {
		return false
	}
	if st.Failures > 0 && now.Sub(st.LastAttempt) < backupRetryAfter {
		return false // do not hammer a failing target
	}
	s.runBackup("system")
	return true
}

// backupLoop checks once a minute until stop is closed. Leftovers of a run
// that was cut short by a crash are removed first.
func (s *Server) backupLoop(stop <-chan struct{}) {
	if dir := s.backupDir(); dir != "" {
		cleanBackupLeftovers(dir)
		if same, err := SameFilesystem(dir, s.Store.DataDir); err == nil && same {
			log.Printf("[!] FW_BACKUP_DIR %s is on the same filesystem as the data directory: it does not protect against loss of that disk", dir)
		}
	}
	t := time.NewTicker(backupTickEvery)
	defer t.Stop()
	for {
		s.backupTick()
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// ---- archives in the backup directory ----

// BackupFile describes one archive in the backup directory.
type BackupFile struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

// listBackupArchives returns the archives of dir, newest first.
func listBackupArchives(dir string) ([]BackupFile, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []BackupFile
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || !strings.HasPrefix(n, backupFilePrefix) || !strings.HasSuffix(n, backupFileSuffix) {
			continue
		}
		if info, err := e.Info(); err == nil {
			out = append(out, BackupFile{Name: n, Size: info.Size(), Modified: info.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Modified.Equal(out[j].Modified) {
			return out[i].Modified.After(out[j].Modified)
		}
		return out[i].Name > out[j].Name
	})
	return out, nil
}

// pruneBackupArchives keeps the newest keep archives and deletes the rest.
// Only files named like Backup's output are touched.
func pruneBackupArchives(dir string, keep int) (int, error) {
	if keep < 1 {
		return 0, errors.New("refusing to prune with keep < 1")
	}
	all, err := listBackupArchives(dir)
	if err != nil || len(all) <= keep {
		return 0, err
	}
	removed := 0
	var firstErr error
	for _, f := range all[keep:] {
		if err := os.Remove(filepath.Join(dir, f.Name)); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed++
	}
	return removed, firstErr
}

// cleanBackupLeftovers removes .partial files and work directories that a
// crashed run left behind. Called at start, before any run can be going.
func cleanBackupLeftovers(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, ".backup-") && (strings.HasSuffix(n, ".partial") || strings.HasPrefix(n, ".backup-work-")) {
			if err := os.RemoveAll(filepath.Join(dir, n)); err != nil {
				log.Printf("[!] removing backup leftover %s: %v", n, err)
			}
		}
	}
}
