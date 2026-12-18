package server

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// backupFixture returns a store with one firewall holding two uploads.
func backupFixture(t *testing.T) (*Store, string) {
	t.Helper()
	st, c, id := loggedInFirewall(t)
	if code, b := c.uploadMany(t, id, []uploadPart{{"a.rsc", "# a\n"}, {"b.rsc", "# b\n"}}); code != 200 {
		t.Fatalf("upload = %d %s", code, b)
	}
	return st, id
}

func TestBackupRestoreRoundtrip(t *testing.T) {
	st, id := backupFixture(t)
	out := t.TempDir()
	res, err := st.Backup(out, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Manifest.Files) != 2 || res.Manifest.AppVersion != "test" || res.Manifest.SchemaVersion != len(migrations) {
		t.Fatalf("manifest = %+v", res.Manifest)
	}
	if info, _ := os.Stat(res.Path); info.Mode().Perm() != 0o600 {
		t.Errorf("archive mode = %v", info.Mode().Perm())
	}
	if left, _ := filepath.Glob(filepath.Join(out, ".backup-*")); len(left) != 0 {
		t.Errorf("work files left: %v", left)
	}

	target := t.TempDir()
	rr, err := RestoreBackup(target, res.Path, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rr.Warnings) != 0 || rr.PreviousDir != "" {
		t.Errorf("restore result = %+v", rr)
	}
	st2, err := OpenStore(target)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	fw, err := st2.GetFirewall(id)
	if err != nil || fw == nil {
		t.Fatalf("firewall missing after restore: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(st2.uploadDir(id), "b.rsc"))
	if err != nil || string(got) != "# b\n" {
		t.Fatalf("upload after restore = %q %v", got, err)
	}
}

func TestRestoreRefusesExistingDataUnlessForced(t *testing.T) {
	st, _ := backupFixture(t)
	res, err := st.Backup(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	old, err := OpenStore(target)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	if _, err := RestoreBackup(target, res.Path, false); !errors.Is(err, ErrRestoreTargetExists) {
		t.Fatalf("err = %v, want ErrRestoreTargetExists", err)
	}
	rr, err := RestoreBackup(target, res.Path, true)
	if err != nil {
		t.Fatal(err)
	}
	if rr.PreviousDir == "" {
		t.Fatal("no previous dir reported")
	}
	if _, err := os.Stat(filepath.Join(rr.PreviousDir, "rampart.db")); err != nil {
		t.Errorf("old database not kept: %v", err)
	}
}

func TestBackupReportsVanishedFileAsRestoreWarning(t *testing.T) {
	st, id := backupFixture(t)
	res, err := st.Backup(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	// rebuild an archive lacking one file the database knows: drop it from the
	// source before a second backup, keeping the row
	if err := os.Remove(filepath.Join(st.uploadDir(id), "a.rsc")); err != nil {
		t.Fatal(err)
	}
	res, err = st.Backup(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	rr, err := RestoreBackup(t.TempDir(), res.Path, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rr.Warnings) != 1 || !strings.Contains(rr.Warnings[0], "a.rsc") {
		t.Fatalf("warnings = %v", rr.Warnings)
	}
}

// writeArchive builds a tar.gz with the given entries for hostile-input tests.
func writeArchive(t *testing.T, entries map[string]string, typ byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for n, c := range entries {
		h := &tar.Header{Name: n, Mode: 0o600, Size: int64(len(c)), Typeflag: typ}
		if typ == tar.TypeSymlink {
			h.Size, h.Linkname = 0, "/etc/passwd"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	f.Close()
	return p
}

func TestRestoreRejectsBadArchives(t *testing.T) {
	cases := map[string]struct {
		entries map[string]string
		typ     byte
	}{
		"traversal":  {map[string]string{"../evil": "x"}, tar.TypeReg},
		"absolute":   {map[string]string{"/etc/evil": "x"}, tar.TypeReg},
		"bad upload": {map[string]string{"uploads/zz/a": "x"}, tar.TypeReg},
		"symlink":    {map[string]string{"rampart.db": ""}, tar.TypeSymlink},
		"no mani":    {map[string]string{"rampart.db": "x"}, tar.TypeReg},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			target := t.TempDir()
			if _, err := RestoreBackup(target, writeArchive(t, c.entries, c.typ), false); err == nil {
				t.Fatal("accepted")
			}
			if _, err := os.Stat(filepath.Join(target, "rampart.db")); err == nil {
				t.Error("database written despite error")
			}
			if left, _ := filepath.Glob(filepath.Join(target, ".restore-*")); len(left) != 0 {
				t.Errorf("staging left: %v", left)
			}
		})
	}
	if _, err := RestoreBackup(t.TempDir(), filepath.Join(t.TempDir(), "missing"), false); err == nil {
		t.Error("missing archive accepted")
	}
}

func TestRestoreDetectsCorruptEntry(t *testing.T) {
	st, id := backupFixture(t)
	res, err := st.Backup(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	// rewrite the archive with one upload's content changed but the manifest kept
	src, _ := os.Open(res.Path)
	gz, _ := gzip.NewReader(src)
	tr := tar.NewReader(gz)
	p := filepath.Join(t.TempDir(), "bad.tar.gz")
	f, _ := os.Create(p)
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		buf := make([]byte, h.Size)
		n, _ := tr.Read(buf)
		buf = buf[:n]
		for n < int(h.Size) {
			m, _ := tr.Read(buf[:int(h.Size)][n:])
			n += m
			buf = buf[:n]
		}
		if strings.HasSuffix(h.Name, "/a.rsc") {
			buf = []byte("# X\n")
		}
		tw.WriteHeader(h)
		tw.Write(buf)
	}
	tw.Close()
	gw.Close()
	f.Close()
	src.Close()
	_ = id
	if _, err := RestoreBackup(t.TempDir(), p, false); err == nil || !strings.Contains(err.Error(), "manifest") {
		t.Fatalf("err = %v, want manifest mismatch", err)
	}
}

func TestBackupToUnwritableDirFailsCleanly(t *testing.T) {
	st, _ := backupFixture(t)
	blocker := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocker, []byte("x"), 0o600)
	if _, err := st.Backup(filepath.Join(blocker, "sub"), "test"); err == nil {
		t.Fatal("backup into a path below a file succeeded")
	}
}

func TestBackupTwiceInOneSecondKeepsBoth(t *testing.T) {
	st, _ := backupFixture(t)
	out := t.TempDir()
	for i := 0; i < 3; i++ {
		if _, err := st.Backup(out, "test"); err != nil {
			t.Fatal(err)
		}
	}
	m, _ := filepath.Glob(filepath.Join(out, backupFilePrefix+"*"+backupFileSuffix))
	if len(m) != 3 {
		t.Fatalf("archives = %v, want 3", m)
	}
}
