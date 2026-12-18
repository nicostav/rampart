package server

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// A backup is one gzip-compressed tar archive holding the complete state of an
// installation: a consistent snapshot of the database, every uploaded config
// file, and a manifest (written last) that lists each entry with its size and
// SHA-256. The uploads are required: the database only knows their names, the
// parsed data is derived from the files on every start.
//
// Layout:
//
//	rampart.db                      database snapshot (VACUUM INTO, WAL included)
//	uploads/<firewall id>/<name>    one entry per uploaded file
//	manifest.json                   BackupManifest
//
// The snapshot and the uploads are not taken at the same instant (no global
// lock). A file deleted in between leaves a database row without a file, which
// restore reports as a warning; a file uploaded in between is an orphan in the
// archive that nothing refers to.
const (
	backupFormatVersion = 1
	backupManifestName  = "manifest.json"
	backupDBName        = "rampart.db"
	backupFilePrefix    = "rampart-backup-"
	backupFileSuffix    = ".tar.gz"

	// maxRestoreEntry bounds one extracted entry (the operator picks the
	// archive, this only stops a corrupt or hostile stream from filling the disk).
	maxRestoreEntry = int64(16) << 30
	maxManifestSize = 64 << 20
)

// BackupEntry describes one archive member.
type BackupEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// BackupManifest is the archive's table of contents. FormatVersion lets a later
// release change the layout (e.g. files moved into the database) and still read
// old archives.
type BackupManifest struct {
	FormatVersion int           `json:"format_version"`
	AppVersion    string        `json:"app_version"`
	SchemaVersion int           `json:"schema_version"`
	Created       string        `json:"created"`
	Database      BackupEntry   `json:"database"`
	Files         []BackupEntry `json:"files"`
}

// BackupResult is what Backup reports.
type BackupResult struct {
	Path     string // final archive
	Size     int64  // archive size on disk
	Manifest BackupManifest
	Skipped  []string // uploads that vanished or had an unusable name while the backup ran
}

// Backup writes a backup archive into dir (created 0700). The archive is built
// as a .partial file and renamed into place only when complete and synced, so a
// failed run leaves no half-written backup and never touches older ones.
func (s *Store) Backup(dir, appVersion string) (*BackupResult, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// the snapshot goes next to the archive, not into the data volume: a full
	// data volume must not get worse because of a backup
	work, err := os.MkdirTemp(dir, ".backup-work-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	snap := filepath.Join(work, backupDBName)
	if _, err := s.db.Exec("VACUUM INTO ?", snap); err != nil {
		return nil, fmt.Errorf("database snapshot: %w", err)
	}
	var schema int
	if err := s.db.QueryRow("SELECT version FROM schema_version LIMIT 1").Scan(&schema); err != nil {
		return nil, fmt.Errorf("schema version: %w", err)
	}

	part, err := os.CreateTemp(dir, ".backup-*.partial") // 0600
	if err != nil {
		return nil, err
	}
	partPath := part.Name()
	ok := false
	defer func() {
		if !ok {
			part.Close()
			os.Remove(partPath)
		}
	}()

	gz := gzip.NewWriter(part)
	tw := tar.NewWriter(gz)
	created := time.Now().UTC()
	m := BackupManifest{
		FormatVersion: backupFormatVersion,
		AppVersion:    appVersion,
		SchemaVersion: schema,
		Created:       created.Format(time.RFC3339),
	}
	res := &BackupResult{}

	if m.Database, err = tarAddFile(tw, backupDBName, snap); err != nil {
		return nil, fmt.Errorf("add database: %w", err)
	}
	uploads := filepath.Join(s.DataDir, "uploads")
	fwDirs, err := os.ReadDir(uploads)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, d := range fwDirs {
		if !d.IsDir() || !fwIDRe.MatchString(d.Name()) {
			continue
		}
		files, err := os.ReadDir(filepath.Join(uploads, d.Name()))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if !f.Type().IsRegular() || strings.HasPrefix(f.Name(), ".upload-") {
				continue // symlinks, directories and in-flight temp files
			}
			rel := path.Join("uploads", d.Name(), f.Name())
			if sanitizeName(f.Name()) != f.Name() {
				res.Skipped = append(res.Skipped, rel+" (unusable file name)")
				continue
			}
			e, err := tarAddFile(tw, rel, filepath.Join(uploads, d.Name(), f.Name()))
			if errors.Is(err, fs.ErrNotExist) {
				res.Skipped = append(res.Skipped, rel+" (deleted during the backup)")
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("add %s: %w", rel, err)
			}
			m.Files = append(m.Files, e)
		}
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := tw.WriteHeader(&tar.Header{Name: backupManifestName, Mode: 0o600, Size: int64(len(raw)), ModTime: created, Typeflag: tar.TypeReg}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(raw); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if err := part.Sync(); err != nil {
		return nil, err
	}
	if err := part.Close(); err != nil {
		return nil, err
	}

	final := filepath.Join(dir, backupFilePrefix+created.Format("20060102T150405Z")+backupFileSuffix)
	for i := 2; ; i++ { // two backups within one second must not overwrite each other
		if _, err := os.Lstat(final); errors.Is(err, fs.ErrNotExist) {
			break
		}
		final = filepath.Join(dir, fmt.Sprintf("%s%s-%d%s", backupFilePrefix, created.Format("20060102T150405Z"), i, backupFileSuffix))
	}
	if err := os.Rename(partPath, final); err != nil {
		return nil, err
	}
	ok = true
	if d, err := os.Open(dir); err == nil { // make the rename durable; best effort
		d.Sync()
		d.Close()
	}
	info, err := os.Stat(final)
	if err != nil {
		return nil, err
	}
	res.Path, res.Size, res.Manifest = final, info.Size(), m
	return res, nil
}

// tarAddFile copies the regular file at src into the archive as name and
// returns its manifest entry. Uploads are replaced by rename and never
// rewritten in place, so the size seen here is the size copied.
func tarAddFile(tw *tar.Writer, name, src string) (BackupEntry, error) {
	f, err := os.Open(src)
	if err != nil {
		return BackupEntry{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return BackupEntry{}, err
	}
	if !info.Mode().IsRegular() {
		return BackupEntry{}, fmt.Errorf("%s is not a regular file", name)
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: info.Size(), ModTime: info.ModTime(), Typeflag: tar.TypeReg}); err != nil {
		return BackupEntry{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(f, info.Size()))
	if err != nil {
		return BackupEntry{}, err
	}
	if n != info.Size() {
		return BackupEntry{}, fmt.Errorf("%s changed while it was read", name)
	}
	return BackupEntry{Path: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// RestoreResult is what RestoreBackup reports.
type RestoreResult struct {
	Manifest    BackupManifest
	Warnings    []string // e.g. database rows whose file is not in the archive
	PreviousDir string   // where the replaced data was moved to (empty when nothing was replaced)
}

// ErrRestoreTargetExists is returned when the data directory already holds a
// database or uploads and force is not set.
var ErrRestoreTargetExists = errors.New("the data directory already contains data")

// validBackupPath accepts exactly the layout Backup writes.
func validBackupPath(name string) bool {
	if name == backupDBName {
		return true
	}
	parts := strings.Split(name, "/")
	return len(parts) == 3 && parts[0] == "uploads" && fwIDRe.MatchString(parts[1]) &&
		parts[2] != "" && sanitizeName(parts[2]) == parts[2] && !strings.HasPrefix(parts[2], ".upload-")
}

// RestoreBackup replaces the state in dataDir with the archive's. It is meant
// for an installation that is not running (stop the server first). The archive
// is unpacked into a staging directory inside dataDir and checked completely
// (layout, sizes, SHA-256, schema version, database integrity) before anything
// existing is touched. Existing data is moved to <dataDir>/pre-restore-<time>,
// never deleted, and only with force.
func RestoreBackup(dataDir, archive string, force bool) (*RestoreResult, error) {
	existing := restoreTargetItems(dataDir)
	if len(existing) > 0 && !force {
		return nil, fmt.Errorf("%w (%s); use -force to move it aside and restore anyway", ErrRestoreTargetExists, strings.Join(existing, ", "))
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	staging, err := os.MkdirTemp(dataDir, ".restore-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(staging)

	m, err := extractBackup(archive, staging)
	if err != nil {
		return nil, err
	}
	if m.SchemaVersion > len(migrations) {
		return nil, fmt.Errorf("the backup is from a newer Rampart (database schema %d, this build supports %d): use that version or newer", m.SchemaVersion, len(migrations))
	}
	warnings, err := checkStagedDB(staging)
	if err != nil {
		return nil, err
	}
	res := &RestoreResult{Manifest: *m, Warnings: warnings}

	// from here on the existing data is replaced
	var moved [][2]string // [from, to] pairs, to roll back on failure
	rollback := func() {
		for i := len(moved) - 1; i >= 0; i-- {
			os.Rename(moved[i][1], moved[i][0])
		}
	}
	move := func(from, to string) error {
		if err := os.Rename(from, to); err != nil {
			return err
		}
		moved = append(moved, [2]string{from, to})
		return nil
	}
	if len(existing) > 0 {
		prev := filepath.Join(dataDir, "pre-restore-"+time.Now().UTC().Format("20060102T150405Z"))
		if err := os.Mkdir(prev, 0o700); err != nil {
			return nil, err
		}
		res.PreviousDir = prev
		for _, name := range []string{"rampart.db", "rampart.db-wal", "rampart.db-shm", "uploads"} {
			src := filepath.Join(dataDir, name)
			if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err := move(src, filepath.Join(prev, name)); err != nil {
				rollback()
				os.Remove(prev)
				return nil, fmt.Errorf("moving existing %s aside: %w", name, err)
			}
		}
	} else {
		os.Remove(filepath.Join(dataDir, "uploads")) // empty dir left by an earlier start
	}
	if err := move(filepath.Join(staging, backupDBName), filepath.Join(dataDir, "rampart.db")); err != nil {
		rollback()
		return nil, err
	}
	stagedUploads := filepath.Join(staging, "uploads")
	if _, err := os.Stat(stagedUploads); errors.Is(err, fs.ErrNotExist) {
		err = os.Mkdir(stagedUploads, 0o700)
		if err != nil {
			rollback()
			return nil, err
		}
	}
	if err := move(stagedUploads, filepath.Join(dataDir, "uploads")); err != nil {
		rollback()
		return nil, err
	}
	return res, nil
}

// restoreTargetItems lists what in dataDir a restore would replace. An empty
// uploads directory (every start creates one) does not count.
func restoreTargetItems(dataDir string) []string {
	var out []string
	for _, n := range []string{"rampart.db", "rampart.db-wal", "rampart.db-shm"} {
		if _, err := os.Lstat(filepath.Join(dataDir, n)); err == nil {
			out = append(out, n)
		}
	}
	if ents, err := os.ReadDir(filepath.Join(dataDir, "uploads")); err == nil && len(ents) > 0 {
		out = append(out, "uploads")
	}
	return out
}

// extractBackup unpacks archive into staging and verifies it against its
// manifest. Only the layout Backup writes is accepted; anything else
// (other paths, links, devices, duplicates, extra or missing entries, wrong
// size or hash) is an error.
func extractBackup(archive, staging string) (*BackupManifest, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("not a backup archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	got := map[string]BackupEntry{}
	var mf *BackupManifest
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unexpected entry %q (type %c) in the archive", h.Name, h.Typeflag)
		}
		if h.Name == backupManifestName {
			if mf != nil {
				return nil, errors.New("the archive has two manifests")
			}
			raw, err := io.ReadAll(io.LimitReader(tr, maxManifestSize+1))
			if err != nil || len(raw) > maxManifestSize {
				return nil, errors.New("manifest unreadable or too large")
			}
			mf = &BackupManifest{}
			if err := json.Unmarshal(raw, mf); err != nil {
				return nil, fmt.Errorf("manifest: %w", err)
			}
			continue
		}
		if !validBackupPath(h.Name) {
			return nil, fmt.Errorf("unexpected path %q in the archive", h.Name)
		}
		if _, dup := got[h.Name]; dup {
			return nil, fmt.Errorf("duplicate entry %q in the archive", h.Name)
		}
		// belt and braces on top of validBackupPath: the target must stay inside staging
		if strings.Contains(h.Name, "..") || !filepath.IsLocal(filepath.FromSlash(h.Name)) {
			return nil, fmt.Errorf("unsafe path %q in the archive", h.Name)
		}
		dst := filepath.Join(staging, filepath.FromSlash(h.Name))
		if !strings.HasPrefix(dst, filepath.Clean(staging)+string(os.PathSeparator)) {
			return nil, fmt.Errorf("unsafe path %q in the archive", h.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		hash := sha256.New()
		n, err := io.Copy(io.MultiWriter(out, hash), io.LimitReader(tr, maxRestoreEntry+1))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, fmt.Errorf("unpacking %s: %w", h.Name, err)
		}
		if n > maxRestoreEntry {
			return nil, fmt.Errorf("entry %s is too large", h.Name)
		}
		got[h.Name] = BackupEntry{Path: h.Name, Size: n, SHA256: hex.EncodeToString(hash.Sum(nil))}
	}

	if mf == nil {
		return nil, errors.New("the archive has no manifest (incomplete or not a Rampart backup)")
	}
	if mf.FormatVersion != backupFormatVersion {
		return nil, fmt.Errorf("backup format %d is not supported by this build (supports %d)", mf.FormatVersion, backupFormatVersion)
	}
	want := map[string]BackupEntry{mf.Database.Path: mf.Database}
	if mf.Database.Path != backupDBName {
		return nil, fmt.Errorf("manifest: database entry is %q, want %q", mf.Database.Path, backupDBName)
	}
	for _, e := range mf.Files {
		if _, dup := want[e.Path]; dup {
			return nil, fmt.Errorf("manifest lists %q twice", e.Path)
		}
		want[e.Path] = e
	}
	for p, e := range want {
		g, ok := got[p]
		if !ok {
			return nil, fmt.Errorf("the archive is missing %q listed in its manifest", p)
		}
		if g.Size != e.Size || g.SHA256 != e.SHA256 {
			return nil, fmt.Errorf("%q does not match its manifest entry (corrupt archive)", p)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			return nil, fmt.Errorf("the archive contains %q, which its manifest does not list", p)
		}
	}
	return mf, nil
}

// checkStagedDB runs an integrity check on the unpacked database and returns a
// warning for every file row whose upload is not in the archive. The database
// is opened read-only and immutable, so no journal or WAL file appears.
func checkStagedDB(staging string) ([]string, error) {
	esc := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(filepath.Join(staging, backupDBName))
	db, err := sql.Open("sqlite", "file:"+esc+"?mode=ro&immutable=1")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var res string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&res); err != nil {
		return nil, fmt.Errorf("the database in the backup is unreadable: %w", err)
	}
	if res != "ok" {
		return nil, fmt.Errorf("the database in the backup is damaged: %s", res)
	}
	rows, err := db.Query("SELECT firewall_id, name FROM files ORDER BY firewall_id, name")
	if err != nil {
		return nil, fmt.Errorf("the database in the backup is unreadable: %w", err)
	}
	defer rows.Close()
	var warnings []string
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		if !fwIDRe.MatchString(id) || sanitizeName(name) != name {
			warnings = append(warnings, fmt.Sprintf("database row %s/%s has an unusable name", id, name))
			continue
		}
		if _, err := os.Stat(filepath.Join(staging, "uploads", id, name)); err != nil {
			warnings = append(warnings, fmt.Sprintf("firewall %s: file %s is in the database but not in the backup", id, name))
		}
	}
	return warnings, rows.Err()
}
