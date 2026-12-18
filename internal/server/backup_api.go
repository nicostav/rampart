package server

import (
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// System-admin API for scheduled backups (see backup_sched.go).

type backupStatusView struct {
	Configured bool         `json:"configured"` // FW_BACKUP_DIR is set
	Dir        string       `json:"dir"`
	SameDisk   bool         `json:"same_disk"` // location shares the data directory's filesystem
	Settings   BackupConfig `json:"settings"`
	Status     BackupStatus `json:"status"`
	Running    bool         `json:"running"`
	NextRun    *time.Time   `json:"next_run,omitempty"`
	Alert      bool         `json:"alert"` // several runs in a row failed
}

func (s *Server) backupView() (*backupStatusView, error) {
	cfg, err := s.Store.BackupConfig()
	if err != nil {
		return nil, err
	}
	st, err := s.Store.BackupStatus()
	if err != nil {
		return nil, err
	}
	dir := s.backupDir()
	v := &backupStatusView{Configured: dir != "", Dir: dir, Settings: cfg, Status: st,
		Running: s.backupRunning(), Alert: st.Failures >= backupFailureAlert}
	if dir != "" {
		if same, err := SameFilesystem(dir, s.Store.DataDir); err == nil {
			v.SameDisk = same
		}
		if cfg.Enabled {
			t := cfg.DueAt(st.LastSuccess, s.backupNow())
			if st.Failures > 0 {
				if retry := st.LastAttempt.Add(backupRetryAfter); retry.After(t) {
					t = retry
				}
			}
			v.NextRun = &t
		}
	}
	return v, nil
}

func (s *Server) handleBackupStatus(w http.ResponseWriter, r *http.Request) {
	v, err := s.backupView()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleBackupSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.Store.BackupConfig()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	// unset fields keep their current value, so a client may send only what it changes
	var body struct {
		Enabled  *bool   `json:"enabled"`
		Interval *string `json:"interval"`
		Time     *string `json:"time"`
		Weekday  *int    `json:"weekday"`
		Keep     *int    `json:"keep"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	wasEnabled := cfg.Enabled
	if body.Enabled != nil {
		cfg.Enabled = *body.Enabled
	}
	if body.Interval != nil {
		cfg.Interval = *body.Interval
	}
	if body.Time != nil {
		cfg.Time = *body.Time
	}
	if body.Weekday != nil {
		cfg.Weekday = *body.Weekday
	}
	if body.Keep != nil {
		cfg.Keep = *body.Keep
	}
	if err := cfg.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// without a location the scheduler stays idle; only switching it on is refused
	if cfg.Enabled && !wasEnabled && s.backupDir() == "" {
		writeErrCode(w, http.StatusConflict, "backup_off", errBackupOff.Error())
		return
	}
	if err := s.Store.SetBackupConfig(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	detail, _ := json.Marshal(cfg)
	s.Store.Audit(currentUser(r).Name, "backup-settings", string(detail))
	s.handleBackupStatus(w, r)
}

func (s *Server) handleBackupList(w http.ResponseWriter, r *http.Request) {
	dir := s.backupDir()
	if dir == "" {
		writeJSON(w, http.StatusOK, []BackupFile{})
		return
	}
	files, err := listBackupArchives(dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the backup directory")
		return
	}
	if files == nil {
		files = []BackupFile{}
	}
	writeJSON(w, http.StatusOK, files)
}

// handleBackupRun starts a backup in the background (202); the panel polls the
// status. One run at a time, and manual runs are at least backupManualGap apart.
func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	if s.backupDir() == "" {
		writeErrCode(w, http.StatusConflict, "backup_off", errBackupOff.Error())
		return
	}
	if s.backupRunning() {
		writeErrCode(w, http.StatusConflict, "backup_running", errBackupRunning.Error())
		return
	}
	if st, err := s.Store.BackupStatus(); err == nil && !st.LastAttempt.IsZero() && s.backupNow().Sub(st.LastAttempt) < backupManualGap {
		w.Header().Set("Retry-After", "10")
		writeErrCode(w, http.StatusTooManyRequests, "too_fast", "wait a few seconds between backups")
		return
	}
	user := currentUser(r).Name
	s.backup.wg.Add(1)
	go func() {
		defer s.backup.wg.Done()
		s.runBackup(user)
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}
