package server

import (
	"errors"
	"os"
	"testing"

	"rampart/internal/demo"
)

func demoSet(t *testing.T) []DemoFirewall {
	t.Helper()
	set, err := demo.Set()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]DemoFirewall, len(set))
	for i, d := range set {
		out[i] = DemoFirewall{Name: d.Name, Vendor: d.Vendor, File: d.File, Data: d.Data, PrevFile: d.PrevFile, PrevData: d.PrevData}
	}
	return out
}

func demoStoreWithAdmin(t *testing.T) (*Store, *User) {
	t.Helper()
	st := openTestStore(t)
	hash, err := HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	adm, err := st.CreateUser("admin", hash, true)
	if err != nil {
		t.Fatal(err)
	}
	return st, adm
}

func TestLoadDemoAndRemove(t *testing.T) {
	st, adm := demoStoreWithAdmin(t)
	set := demoSet(t)

	created, err := st.LoadDemo(set)
	if err != nil || !created {
		t.Fatalf("LoadDemo = %v, %v", created, err)
	}
	tn := tenantByName(t, st, DemoTenantName)
	if role, _ := st.MemberRole(tn.ID, adm.ID); role != RoleTenantAdmin {
		t.Errorf("admin role in Demo = %q, want tenant_admin", role)
	}
	fws, _ := st.ListFirewalls()
	if len(fws) != len(set) {
		t.Fatalf("%d firewalls, want %d", len(fws), len(set))
	}
	cache := newParseCache()
	vendors := map[string]bool{}
	for i := range fws {
		fw := fws[i]
		if fw.TenantID != tn.ID || fw.ActiveFile == "" || fw.Vendor == "auto" {
			t.Errorf("firewall %s not set up: %+v", fw.Name, fw)
		}
		if r := cache.parseFirewall(st, &fw); r.err != nil {
			t.Errorf("demo firewall %s does not parse: %v", fw.Name, r.err)
		}
		vendors[fw.Vendor] = true
	}
	for _, v := range []string{"fortigate", "mikrotik", "opnsense", "pfsense", "panos"} {
		if !vendors[v] {
			t.Errorf("no demo firewall for vendor %s", v)
		}
	}

	// idempotent: a second run changes nothing
	created, err = st.LoadDemo(set)
	if err != nil || created {
		t.Fatalf("second LoadDemo = %v, %v; want false, nil", created, err)
	}
	if again, _ := st.ListFirewalls(); len(again) != len(set) {
		t.Errorf("second LoadDemo changed the firewall count to %d", len(again))
	}

	dir := st.uploadDir(fws[0].ID)
	removed, err := st.RemoveDemo(false)
	if err != nil || !removed {
		t.Fatalf("RemoveDemo = %v, %v", removed, err)
	}
	if left, _ := st.ListFirewalls(); len(left) != 0 {
		t.Errorf("%d firewalls left after RemoveDemo", len(left))
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("upload dir still exists: %v", err)
	}
	if removed, err := st.RemoveDemo(false); err != nil || removed {
		t.Errorf("second RemoveDemo = %v, %v; want false, nil", removed, err)
	}
}

func TestLoadDemoNeedsSystemAdmin(t *testing.T) {
	st := openTestStore(t)
	if _, err := st.LoadDemo(demoSet(t)); !errors.Is(err, ErrNoSystemAdmin) {
		t.Fatalf("err = %v, want ErrNoSystemAdmin", err)
	}
	if tn, _ := st.demoTenant(); tn != nil {
		t.Errorf("failed load left the Demo tenant behind: %+v", tn)
	}
}

func TestRemoveDemoKeepsForeignFirewalls(t *testing.T) {
	st, adm := demoStoreWithAdmin(t)
	if _, err := st.LoadDemo(demoSet(t)); err != nil {
		t.Fatal(err)
	}
	tn := tenantByName(t, st, DemoTenantName)
	own := Firewall{ID: newID(), Name: "mine", Vendor: "mikrotik", Owner: "admin", Created: now(), TenantID: tn.ID, CreatedByID: adm.ID}
	if err := st.CreateFirewall(own); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RemoveDemo(false); !errors.Is(err, ErrDemoNotEmpty) {
		t.Fatalf("err = %v, want ErrDemoNotEmpty", err)
	}
	if fws, _ := st.ListFirewalls(); len(fws) != len(demoSet(t))+1 {
		t.Errorf("refused RemoveDemo deleted something: %d firewalls", len(fws))
	}
	if removed, err := st.RemoveDemo(true); err != nil || !removed {
		t.Fatalf("forced RemoveDemo = %v, %v", removed, err)
	}
	if fws, _ := st.ListFirewalls(); len(fws) != 0 {
		t.Errorf("%d firewalls left after forced remove", len(fws))
	}
}

// A demo firewall with an older version gets both files, and the current one stays active.
func TestLoadDemoStoresOlderVersion(t *testing.T) {
	st, _ := demoStoreWithAdmin(t)
	set := demoSet(t)
	if _, err := st.LoadDemo(set); err != nil {
		t.Fatal(err)
	}
	fws, err := st.ListFirewalls()
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, d := range set {
		if d.PrevFile == "" {
			continue
		}
		for _, f := range fws {
			if f.Name != d.Name {
				continue
			}
			found++
			files, _ := st.ListFiles(f.ID)
			if len(files) != 2 || f.ActiveFile != d.File {
				t.Errorf("%s: files=%d active=%q, want 2 files and %q active", d.Name, len(files), f.ActiveFile, d.File)
			}
		}
	}
	if found == 0 {
		t.Error("no demo firewall with an older version")
	}
}
