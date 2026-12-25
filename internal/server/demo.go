package server

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// DemoTenantName is the tenant `rampart load-demo` creates.
const DemoTenantName = "Demo"

// demoOwner marks firewalls created by load-demo, so remove-demo only deletes
// what it created.
const demoOwner = "load-demo"

var (
	ErrNoSystemAdmin = errors.New("no active system admin exists yet (start the server with FW_ADMIN_PASSWORD or run init-admin first)")
	ErrDemoNotEmpty  = errors.New("the Demo tenant contains firewalls that were not loaded by load-demo (use -force to delete them too)")
)

// DemoFirewall is one firewall to load: its name, vendor and active config
// file, plus optionally an older version of it (uploaded, not active).
type DemoFirewall struct {
	Name, Vendor, File string
	Data               []byte
	PrevFile           string
	PrevData           []byte
}

func (s *Store) demoTenant() (*Tenant, error) {
	ts, err := s.ListTenants()
	if err != nil {
		return nil, err
	}
	for i := range ts {
		if strings.EqualFold(ts[i].Name, DemoTenantName) {
			return &ts[i], nil
		}
	}
	return nil, nil
}

// LoadDemo creates the "Demo" tenant with the given firewalls (the file becomes
// the active config) and adds every active system admin as tenant admin; a
// bare system admin has no firewall access otherwise. It does nothing and
// reports created=false when the tenant already exists. A failure midway
// removes what was created.
func (s *Store) LoadDemo(set []DemoFirewall) (created bool, err error) {
	if t, err := s.demoTenant(); err != nil || t != nil {
		return false, err
	}
	users, err := s.ListUsers()
	if err != nil {
		return false, err
	}
	var admins []UserInfo
	for _, u := range users {
		if u.SystemAdmin && !u.Disabled {
			admins = append(admins, u)
		}
	}
	if len(admins) == 0 {
		return false, ErrNoSystemAdmin
	}
	t, err := s.CreateTenant(DemoTenantName)
	if err != nil {
		return false, err
	}
	var made []string
	defer func() {
		if err != nil {
			for _, id := range made {
				s.DeleteFirewall(id)
			}
			s.DeleteTenant(t.ID)
		}
	}()
	for _, a := range admins {
		if err = s.AddMember(t.ID, a.ID, RoleTenantAdmin, true); err != nil {
			return false, err
		}
	}
	for _, d := range set {
		fw := Firewall{ID: newID(), Name: d.Name, Vendor: d.Vendor, Owner: demoOwner, Created: now(),
			TenantID: t.ID, CreatedByID: admins[0].ID}
		if err = s.CreateFirewall(fw); err != nil {
			return false, err
		}
		made = append(made, fw.ID)
		store := func(file string, data []byte) (string, error) {
			name := sanitizeName(file)
			if name == "" {
				return "", fmt.Errorf("bad demo file name %q", file)
			}
			if _, code, msg := saveUpload(s.uploadDir(fw.ID), name, bytes.NewReader(data), int64(maxFileBytes)); msg != "" {
				return "", fmt.Errorf("storing %s: %s (%d)", file, msg, code)
			}
			return name, s.AddFile(fw.ID, name, int64(len(data)), demoOwner)
		}
		if d.PrevFile != "" { // the older version first; the main file stays the active one
			if _, err = store(d.PrevFile, d.PrevData); err != nil {
				return false, err
			}
		}
		var name string
		if name, err = store(d.File, d.Data); err != nil {
			return false, err
		}
		if err = s.UpdateFirewall(fw.ID, fw.Name, fw.Vendor, name); err != nil {
			return false, err
		}
	}
	s.AuditIn(t.ID, "cli", "cli-load-demo", fmt.Sprintf("%d firewalls", len(set)))
	return true, nil
}

// RemoveDemo deletes the "Demo" tenant with its firewalls and files. Firewalls
// that load-demo did not create (someone added their own) are only deleted with
// force. It reports removed=false when there is no Demo tenant.
func (s *Store) RemoveDemo(force bool) (removed bool, err error) {
	t, err := s.demoTenant()
	if err != nil || t == nil {
		return false, err
	}
	fws, err := s.ListFirewalls()
	if err != nil {
		return false, err
	}
	var mine []Firewall
	for _, f := range fws {
		if f.TenantID != t.ID {
			continue
		}
		if f.Owner != demoOwner && !force {
			return false, ErrDemoNotEmpty
		}
		mine = append(mine, f)
	}
	for _, f := range mine {
		if err := s.DeleteFirewall(f.ID); err != nil {
			return false, err
		}
	}
	if err := s.DeleteTenant(t.ID); err != nil {
		return false, err
	}
	s.Audit("cli", "cli-remove-demo", fmt.Sprintf("%d firewalls", len(mine)))
	return true, nil
}
