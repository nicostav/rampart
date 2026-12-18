package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestLooksLikeUserName(t *testing.T) {
	long := strings.Repeat("a", maxLoggedUnknownName+1)
	for name, want := range map[string]bool{
		"admin":                        true,
		"j.doe@example.org":            true,
		strings.Repeat("a", 32):        true,
		long:                           false,
		"correct horse battery staple": false, // whitespace
		"tab\tname":                    false,
		"zero​width":                   false, // format character
		"":                             false,
	} {
		if got := looksLikeUserName(name); got != want {
			t.Errorf("looksLikeUserName(%q) = %v, want %v", name, got, want)
		}
	}
}

// Failed logins: a name that looks like a username is logged as typed (guessing
// stays visible), anything else becomes "(unknown user)" so a password pasted
// into the name field never reaches the audit log. The answer must not differ.
func TestFailedLoginAuditName(t *testing.T) {
	_, st, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}

	pasted := "hunter2 pasted password with spaces"
	attempts := []string{"root", pasted, "admin"}
	var first []byte
	for i, name := range attempts {
		code, body, _ := c.do("POST", "/api/login", map[string]string{"name": name, "password": "wrong"}, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("%q: status %d, want 401", name, code)
		}
		if i == 0 {
			first = body
		} else if string(body) != string(first) {
			t.Fatalf("%q: response differs: %q vs %q", name, body, first)
		}
	}

	rows, err := st.ListAudit(AuditFilter{All: true, Action: "login-failed", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if r.User == pasted {
			t.Fatalf("pasted password-like name was logged: %+v", r)
		}
		seen[r.User] = true
	}
	for _, want := range []string{"root", "(unknown user)", "admin"} {
		if !seen[want] {
			t.Errorf("no login-failed entry for %q, got %v", want, seen)
		}
	}
}
