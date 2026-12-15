package main

import (
	"flag"
	"fmt"
	"os"

	"fwreview/internal/demo"
	"fwreview/internal/server"
)

// Demo data for a fresh installation: `load-demo` creates the tenant "Demo"
// with synthetic firewalls of every supported vendor, `remove-demo` deletes it
// again. Both go through the store, are idempotent and audit-logged as "cli".
//
//	fwreview load-demo   -data DIR
//	fwreview remove-demo [-force] -data DIR

func runLoadDemo(args []string) int {
	st, code := openForUsers("load-demo", args, nil, nil)
	if st == nil {
		return code
	}
	defer st.Close()
	set, err := demo.Set()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fws := make([]server.DemoFirewall, len(set))
	for i, d := range set {
		fws[i] = server.DemoFirewall{Name: d.Name, Vendor: d.Vendor, File: d.File, Data: d.Data}
	}
	created, err := st.LoadDemo(fws)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if !created {
		fmt.Printf("[=] Tenant %q already exists; nothing changed (fwreview remove-demo deletes it)\n", server.DemoTenantName)
		return 0
	}
	fmt.Printf("[+] Loaded %d demo firewalls into tenant %q; every active system admin is a tenant admin there\n", len(fws), server.DemoTenantName)
	return 0
}

func runRemoveDemo(args []string) int {
	var force *bool
	st, code := openForUsers("remove-demo", args, func(fs *flag.FlagSet) {
		force = fs.Bool("force", false, "also delete firewalls in the tenant that were not loaded by load-demo")
	}, nil)
	if st == nil {
		return code
	}
	defer st.Close()
	removed, err := st.RemoveDemo(*force)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if !removed {
		fmt.Printf("[=] No tenant %q; nothing to remove\n", server.DemoTenantName)
		return 0
	}
	fmt.Printf("[+] Removed tenant %q with its firewalls\n", server.DemoTenantName)
	return 0
}
