package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestServer(t *testing.T) (*Server, *Store, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hash, err := HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	adm, err := st.CreateUser("admin", hash, true)
	if err != nil {
		t.Fatal(err)
	}
	// system admins have no implicit access to firewall data: the test admin
	// is also a tenant admin of the migration's "Default" tenant (the explicit
	// "break-glass" membership), so tests can create and use firewalls.
	if err := st.SetMember(tenantByName(t, st, "Default").ID, adm.ID, RoleTenantAdmin); err != nil {
		t.Fatal(err)
	}
	srv := New(st, "../../web")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, st, ts
}

type client struct {
	t    *testing.T
	base string
	jar  map[string]string
}

func (c *client) do(method, path string, body any, contentType string) (int, []byte, http.Header) {
	c.t.Helper()
	var rdr io.Reader
	if body != nil {
		switch b := body.(type) {
		case []byte:
			rdr = bytes.NewReader(b)
		default:
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil && contentType == "" {
		contentType = "application/json"
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range c.jar {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, sc := range resp.Header.Values("Set-Cookie") {
		parts := strings.SplitN(strings.Split(sc, ";")[0], "=", 2)
		if len(parts) == 2 {
			c.jar[parts[0]] = parts[1]
		}
	}
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Header
}

func (c *client) upload(t *testing.T, fwID, field, filename, content string) (int, []byte) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile(field, filename)
	fw.Write([]byte(content))
	mw.Close()
	code, raw, _ := c.do("POST", "/api/firewalls/"+fwID+"/upload", buf.Bytes(), mw.FormDataContentType())
	return code, raw
}

func TestAuthAndCRUD(t *testing.T) {
	_, st, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}

	// unauthenticated API is rejected
	code, _, _ := c.do("GET", "/api/firewalls", nil, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/firewalls = %d, want 401", code)
	}
	// static UI is public
	code, _, h := c.do("GET", "/", nil, "")
	if code != 200 || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET / = %d cache=%q", code, h.Get("Cache-Control"))
	}
	// wrong password
	code, _, _ = c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "nope-nope"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("bad login = %d", code)
	}
	// right password
	code, raw, _ := c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	if code != 200 {
		t.Fatalf("login = %d %s", code, raw)
	}
	// create firewall
	code, raw, _ = c.do("POST", "/api/firewalls", map[string]string{"name": "HQ"}, "")
	if code != http.StatusCreated {
		t.Fatalf("create = %d %s", code, raw)
	}
	var fw firewallJSON
	json.Unmarshal(raw, &fw)
	if fw.ID == "" || fw.Owner != "admin" {
		t.Fatalf("bad firewall: %+v", fw)
	}
	// upload the mikrotik sample
	sample, err := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	if err != nil {
		t.Fatal(err)
	}
	code, raw = c.upload(t, fw.ID, "files", "mt_hq.rsc", string(sample))
	if code != 200 {
		t.Fatalf("upload = %d %s", code, raw)
	}
	var up struct {
		Saved []string `json:"saved"`
		Parse struct {
			OK       bool     `json:"ok"`
			Vendor   string   `json:"vendor"`
			Policies int      `json:"policies"`
			Warnings []string `json:"warnings"`
		} `json:"parse"`
	}
	json.Unmarshal(raw, &up)
	if !up.Parse.OK || up.Parse.Vendor != "mikrotik" || up.Parse.Policies != 7 {
		t.Fatalf("parse summary = %+v", up.Parse)
	}
	// vendor "auto" is fixed to the detected vendor after the first parse
	code, raw, _ = c.do("GET", "/api/firewalls/"+fw.ID, nil, "")
	if code != 200 {
		t.Fatalf("get firewall = %d %s", code, raw)
	}
	var fwFixed firewallJSON
	json.Unmarshal(raw, &fwFixed)
	if fwFixed.Vendor != "mikrotik" {
		t.Fatalf("vendor not fixed after parse: %q", fwFixed.Vendor)
	}
	// "auto" and unknown vendors are no longer accepted as a type
	code, _, _ = c.do("POST", "/api/firewalls", map[string]string{"name": "X", "vendor": "cisco"}, "")
	if code != http.StatusBadRequest {
		t.Fatalf("create with unknown vendor = %d, want 400", code)
	}
	code, _, _ = c.do("PATCH", "/api/firewalls/"+fw.ID, map[string]string{"vendor": "auto"}, "")
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH vendor=auto = %d, want 400", code)
	}
	// data endpoint returns the parsed payload
	code, raw, _ = c.do("GET", "/api/firewalls/"+fw.ID+"/data", nil, "")
	if code != 200 {
		t.Fatalf("data = %d %s", code, raw)
	}
	var top struct {
		Sites []struct {
			ID       string `json:"id"`
			Policies []any  `json:"policies"`
		} `json:"sites"`
	}
	json.Unmarshal(raw, &top)
	if len(top.Sites) != 1 || top.Sites[0].ID != "HQ" || len(top.Sites[0].Policies) != 7 {
		t.Fatalf("data payload wrong: %+v", top)
	}
	// path traversal is sanitized (file lands in the firewall's own dir as "evil")
	code, raw = c.upload(t, fw.ID, "files", "../../../etc/evil", string(sample))
	var up2 struct {
		Saved []string `json:"saved"`
	}
	json.Unmarshal(raw, &up2)
	if code != 200 || len(up2.Saved) != 1 || up2.Saved[0] != "evil" {
		t.Fatalf("traversal upload = %d %s", code, raw)
	}
	if _, err := os.Stat(filepath.Join(st.uploadDir(fw.ID), "evil")); err != nil {
		t.Fatalf("sanitized file not stored in firewall dir: %v", err)
	}
	// delete file + firewall
	code, _, _ = c.do("DELETE", "/api/firewalls/"+fw.ID+"/files/evil", nil, "")
	if code != 200 {
		t.Fatalf("delete file = %d", code)
	}
	// after deleting the second file the payload is back to 7 policies
	code, raw, _ = c.do("GET", "/api/firewalls/"+fw.ID+"/data", nil, "")
	json.Unmarshal(raw, &top)
	if code != 200 || len(top.Sites[0].Policies) != 7 {
		t.Fatalf("data after delete = %d, policies %d", code, len(top.Sites[0].Policies))
	}
	code, _, _ = c.do("DELETE", "/api/firewalls/"+fw.ID, nil, "")
	if code != 200 {
		t.Fatalf("delete firewall = %d", code)
	}
	code, _, _ = c.do("GET", "/api/firewalls/"+fw.ID+"/data", nil, "")
	if code != 404 {
		t.Fatalf("deleted firewall data = %d, want 404", code)
	}
}

func TestActiveFile(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": "HQ"}, "")
	var fw firewallJSON
	json.Unmarshal(raw, &fw)
	hq, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	br, _ := os.ReadFile("../../testdata/samples/mt_branch.rsc")
	if code, raw := c.upload(t, fw.ID, "files", "mt_hq.rsc", string(hq)); code != 200 {
		t.Fatalf("upload hq = %d %s", code, raw)
	}
	if code, raw := c.upload(t, fw.ID, "files", "mt_branch.rsc", string(br)); code != 200 {
		t.Fatalf("upload br = %d %s", code, raw)
	}

	dataPolicies := func() (int, string) {
		t.Helper()
		code, raw, _ := c.do("GET", "/api/firewalls/"+fw.ID+"/data", nil, "")
		if code != 200 {
			t.Fatalf("data = %d %s", code, raw)
		}
		var top struct {
			Sites []struct {
				ID       string `json:"id"`
				Policies []any  `json:"policies"`
			} `json:"sites"`
		}
		json.Unmarshal(raw, &top)
		if len(top.Sites) != 1 {
			t.Fatalf("want 1 merged site, got %d", len(top.Sites))
		}
		return len(top.Sites[0].Policies), top.Sites[0].ID
	}
	getActive := func() string {
		t.Helper()
		code, raw, _ := c.do("GET", "/api/firewalls/"+fw.ID, nil, "")
		if code != 200 {
			t.Fatalf("get fw = %d %s", code, raw)
		}
		var f firewallJSON
		json.Unmarshal(raw, &f)
		return f.ActiveFile
	}

	// the latest upload is automatically the active config (branch: 5 policies)
	if a := getActive(); a != "mt_branch.rsc" {
		t.Fatalf("active_file after uploads = %q, want mt_branch.rsc", a)
	}
	if n, id := dataPolicies(); n != 5 || id != "HQ" { // site id = firewall name; only the file changed
		t.Fatalf("active data = %d policies site %q, want 5 / HQ", n, id)
	}
	// switch to the other file: only it is parsed
	code, raw, _ := c.do("PATCH", "/api/firewalls/"+fw.ID, map[string]string{"active_file": "mt_hq.rsc"}, "")
	if code != 200 {
		t.Fatalf("PATCH active_file = %d %s", code, raw)
	}
	if n, _ := dataPolicies(); n != 7 {
		t.Fatalf("after switch, policies = %d, want 7", n)
	}
	// unknown file is rejected
	if code, _, _ := c.do("PATCH", "/api/firewalls/"+fw.ID, map[string]string{"active_file": "nope.rsc"}, ""); code != http.StatusBadRequest {
		t.Fatalf("PATCH unknown file = %d, want 400", code)
	}
	// "no active file" is no longer possible while files exist
	if code, _, _ := c.do("PATCH", "/api/firewalls/"+fw.ID, map[string]string{"active_file": ""}, ""); code != http.StatusBadRequest {
		t.Fatalf("PATCH empty active_file = %d, want 400", code)
	}
	// deleting the active file re-points to the remaining one
	c.do("PATCH", "/api/firewalls/"+fw.ID, map[string]string{"active_file": "mt_branch.rsc"}, "")
	if code, _, _ := c.do("DELETE", "/api/firewalls/"+fw.ID+"/files/mt_branch.rsc", nil, ""); code != 200 {
		t.Fatalf("delete active file = %d", code)
	}
	if a := getActive(); a != "mt_hq.rsc" {
		t.Fatalf("active_file after deleting it = %q, want mt_hq.rsc", a)
	}
	if n, _ := dataPolicies(); n != 7 {
		t.Fatalf("after delete, policies = %d, want 7", n)
	}
	// deleting the last file leaves no active file and no parseable config
	if code, _, _ := c.do("DELETE", "/api/firewalls/"+fw.ID+"/files/mt_hq.rsc", nil, ""); code != 200 {
		t.Fatalf("delete last file = %d", code)
	}
	if a := getActive(); a != "" {
		t.Fatalf("active_file with no files = %q, want empty", a)
	}
	if code, _, _ := c.do("GET", "/api/firewalls/"+fw.ID+"/data", nil, ""); code != http.StatusUnprocessableEntity {
		t.Fatalf("data with no files = %d, want 422", code)
	}
}

func TestReviewMatchesGolden(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	hqSample, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	brSample, _ := os.ReadFile("../../testdata/samples/mt_branch.rsc")
	var ids []string
	for name, content := range map[string]string{"HQ": string(hqSample), "BR": string(brSample)} {
		_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": name}, "")
		var fw firewallJSON
		json.Unmarshal(raw, &fw)
		code, raw := c.upload(t, fw.ID, "files", strings.ToLower(name)+".rsc", content)
		if code != 200 {
			t.Fatalf("upload %s = %d %s", name, code, raw)
		}
		ids = append(ids, fw.ID)
	}
	code, raw, _ := c.do("POST", "/api/review", map[string][]string{"ids": ids}, "")
	if code != 200 {
		t.Fatalf("review = %d %s", code, raw)
	}
	var top struct {
		Links []struct {
			SelectorsMatch bool `json:"selectors_match"`
		} `json:"links"`
		Paths []any `json:"paths"`
	}
	json.Unmarshal(raw, &top)
	// matches testdata/golden/mt_two_site.json: 1 link, 7 paths, selectors match
	if len(top.Links) != 1 || !top.Links[0].SelectorsMatch || len(top.Paths) != 7 {
		t.Fatalf("review = %d links, %d paths", len(top.Links), len(top.Paths))
	}
}

func TestAuditEndpoint(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": "HQ"}, "")
	var fw firewallJSON
	json.Unmarshal(raw, &fw)
	sample, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	if code, raw := c.upload(t, fw.ID, "files", "mt_hq.rsc", string(sample)); code != 200 {
		t.Fatalf("upload = %d %s", code, raw)
	}
	// unauthenticated audit is rejected
	anon := &client{t: t, base: ts.URL, jar: map[string]string{}}
	if code, _, _ := anon.do("GET", "/api/firewalls/"+fw.ID+"/audit", nil, ""); code != http.StatusUnauthorized {
		t.Fatalf("anon audit = %d, want 401", code)
	}
	code, raw, _ := c.do("GET", "/api/firewalls/"+fw.ID+"/audit", nil, "")
	if code != 200 {
		t.Fatalf("audit = %d %s", code, raw)
	}
	var res struct {
		Site         string `json:"site"`
		Vendor       string `json:"vendor"`
		RulesVersion string `json:"rules_version"`
		Findings     []struct {
			Key      string `json:"key"`
			Severity string `json:"severity"`
			Category string `json:"category"`
			Ref      string `json:"ref"`
			Text     string `json:"text"`
		} `json:"findings"`
	}
	json.Unmarshal(raw, &res)
	if res.Site != "HQ" || res.Vendor != "mikrotik" || res.RulesVersion == "" {
		t.Fatalf("bad audit response: site=%q vendor=%q ver=%q", res.Site, res.Vendor, res.RulesVersion)
	}
	if len(res.Findings) == 0 {
		t.Fatal("expected findings for the sample config")
	}
	for _, f := range res.Findings {
		if f.Key == "" || f.Severity == "" || f.Category == "" || f.Text == "" {
			t.Fatalf("incomplete finding: %+v", f)
		}
	}
	// the sample's unrestricted outbound accept rule must be flagged
	found := false
	for _, f := range res.Findings {
		if f.Key == "policy-any-source-wan" || f.Key == "policy-not-logged" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected policy findings on sample, got %+v", res.Findings)
	}
	// review payload carries the audits map
	code, raw, _ = c.do("POST", "/api/review", map[string][]string{"ids": {fw.ID}}, "")
	if code != 200 {
		t.Fatalf("review = %d %s", code, raw)
	}
	var rev struct {
		Audits map[string][]any `json:"audits"`
	}
	json.Unmarshal(raw, &rev)
	if len(rev.Audits["HQ"]) == 0 {
		t.Fatalf("review audits missing for site HQ (keys: %v)", rev.Audits)
	}
	// unknown firewall -> 404
	if code, _, _ := c.do("GET", "/api/firewalls/0000000000000000/audit", nil, ""); code != 404 {
		t.Fatalf("audit unknown fw = %d, want 404", code)
	}
}

func TestOwnership(t *testing.T) {
	_, st, ts := newTestServer(t)
	admin := &client{t: t, base: ts.URL, jar: map[string]string{}}
	admin.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	// admin creates bob
	hash, _ := HashPassword("bob-password-1")
	bobU, err := st.CreateUser("bob", hash, false)
	if err != nil {
		t.Fatal(err)
	}
	bobT, _ := st.CreateTenant("bob-tenant")
	st.SetMember(bobT.ID, bobU.ID, RoleTenantAdmin)
	_, raw, _ := admin.do("POST", "/api/firewalls", map[string]string{"name": "HQ"}, "")
	var fw firewallJSON
	json.Unmarshal(raw, &fw)

	bob := &client{t: t, base: ts.URL, jar: map[string]string{}}
	code, _, _ := bob.do("POST", "/api/login", map[string]string{"name": "bob", "password": "bob-password-1"}, "")
	if code != 200 {
		t.Fatalf("bob login = %d", code)
	}
	// bob cannot touch admin's firewall through any endpoint, and the answer
	// is the same 404 as for a nonexistent ID (no existence oracle)
	missing := "0123456789abcdef"
	for _, ep := range []struct{ method, path string }{
		{"GET", ""}, {"PATCH", ""}, {"DELETE", ""},
		{"GET", "/files"}, {"GET", "/data"}, {"GET", "/audit"},
		{"POST", "/upload"}, {"DELETE", "/files/x"},
	} {
		code, _, _ = bob.do(ep.method, "/api/firewalls/"+fw.ID+ep.path, map[string]string{}, "")
		codeMissing, _, _ := bob.do(ep.method, "/api/firewalls/"+missing+ep.path, map[string]string{}, "")
		if code != http.StatusNotFound || codeMissing != http.StatusNotFound {
			t.Fatalf("bob %s %s = %d (missing id: %d), want 404 for both", ep.method, ep.path, code, codeMissing)
		}
	}
	code, _, _ = bob.do("POST", "/api/review", map[string]any{"ids": []string{fw.ID}}, "")
	if code != http.StatusNotFound {
		t.Fatalf("bob review of admin firewall = %d, want 404", code)
	}
	// the list only contains the caller's own firewalls (admin sees all)
	_, raw, _ = bob.do("POST", "/api/firewalls", map[string]string{"name": "Bobs"}, "")
	var bobFw firewallJSON
	json.Unmarshal(raw, &bobFw)
	listIDs := func(c *client) []string {
		_, raw, _ := c.do("GET", "/api/firewalls", nil, "")
		var l struct {
			Firewalls []firewallJSON `json:"firewalls"`
		}
		json.Unmarshal(raw, &l)
		var ids []string
		for _, f := range l.Firewalls {
			ids = append(ids, f.ID)
		}
		return ids
	}
	if ids := listIDs(bob); len(ids) != 1 || ids[0] != bobFw.ID {
		t.Fatalf("bob's list = %v, want only %s", ids, bobFw.ID)
	}
	// the system admin has no implicit access: only its own tenant's firewall,
	// and bob's is as invisible (404) to it as admin's is to bob
	if ids := listIDs(admin); len(ids) != 1 || ids[0] != fw.ID {
		t.Fatalf("admin's list = %v, want only %s", ids, fw.ID)
	}
	if code, _, _ := admin.do("GET", "/api/firewalls/"+bobFw.ID, nil, ""); code != http.StatusNotFound {
		t.Fatalf("system admin GET of another tenant's firewall = %d, want 404", code)
	}
	// a tenant admin cannot create platform-level users: a tenant is required,
	// and it must be their own (the system admin's Default tenant is invisible to bob)
	code, _, _ = bob.do("POST", "/api/users", map[string]string{"name": "x", "password": "xxxxxxxx"}, "")
	if code != http.StatusBadRequest {
		t.Fatalf("bob POST /api/users without tenant = %d, want 400", code)
	}
	code, _, _ = bob.do("POST", "/api/users", map[string]any{"name": "x", "password": "xxxxxxxx", "tenant_id": fw.TenantID}, "")
	if code != http.StatusNotFound {
		t.Fatalf("bob POST /api/users into a foreign tenant = %d, want 404", code)
	}
	// admin can
	code, _, _ = admin.do("POST", "/api/users", map[string]string{"name": "carol", "password": "carol-password-1"}, "")
	if code != http.StatusCreated {
		t.Fatalf("admin POST /api/users = %d", code)
	}
}
