package server

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"fwreview/internal/fwanalysis"
)

func uploadSamplePair(t *testing.T, c *client) map[string]string {
	t.Helper()
	hq, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	br, _ := os.ReadFile("../../testdata/samples/mt_branch.rsc")
	ids := map[string]string{}
	for _, s := range []struct{ name, file, body string }{{"HQ", "hq.rsc", string(hq)}, {"BR", "br.rsc", string(br)}} {
		_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": s.name}, "")
		var fw firewallJSON
		json.Unmarshal(raw, &fw)
		if code, raw := c.upload(t, fw.ID, "files", s.file, s.body); code != 200 {
			t.Fatalf("upload %s = %d %s", s.name, code, raw)
		}
		ids[s.name] = fw.ID
	}
	return ids
}

func TestTraceEndpoint(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	ids := uploadSamplePair(t, c)

	trace := func(body map[string]any) (int, fwanalysis.TraceResult, []byte) {
		code, raw, _ := c.do("POST", "/api/trace", body, "")
		var res fwanalysis.TraceResult
		json.Unmarshal(raw, &res)
		return code, res, raw
	}
	q := map[string]any{"ids": []string{ids["HQ"], ids["BR"]}, "from": ids["HQ"],
		"src": "10.10.0.5", "dst": "10.20.0.9", "proto": "tcp", "port": 443}

	// two firewalls: the packet is followed through the tunnel to the branch
	code, res, raw := trace(q)
	if code != http.StatusOK || len(res.Hops) != 2 {
		t.Fatalf("trace = %d %s", code, raw)
	}
	if res.Hops[0].Site != "HQ" || res.Hops[0].Tunnel == "" || res.Hops[1].Site != "BR" {
		t.Fatalf("hops = %+v", res.Hops)
	}
	if res.Hops[0].Decisive == nil || res.Hops[0].Decisive.Name != "LAN to Branch via VPN" {
		t.Fatalf("hq decisive = %+v", res.Hops[0].Decisive)
	}

	// one firewall alone ends at the tunnel (no peer to follow)
	q["ids"] = []string{ids["HQ"]}
	code, res, raw = trace(q)
	if code != http.StatusOK || res.Verdict != fwanalysis.VerdictNoRoute {
		t.Fatalf("single trace = %d %s", code, raw)
	}

	// bad input is a 400 with a message, a foreign "from" too
	for name, mod := range map[string]func(){
		"bad ip":   func() { q["src"] = "nope" },
		"bad from": func() { q["from"] = ids["BR"] },
	} {
		q["src"], q["from"] = "10.10.0.5", ids["HQ"]
		mod()
		if code, _, raw := trace(q); code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, code, raw)
		}
	}
}
