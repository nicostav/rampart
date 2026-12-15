package main

import "testing"

func TestHealthURL(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0:8000":    "http://127.0.0.1:8000/healthz",
		"127.0.0.1:18000": "http://127.0.0.1:18000/healthz",
		":8000":           "http://127.0.0.1:8000/healthz",
		"[::]:8000":       "http://127.0.0.1:8000/healthz",
		"192.168.1.5:80":  "http://192.168.1.5:80/healthz",
	} {
		got, err := healthURL(in)
		if err != nil || got != want {
			t.Errorf("healthURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := healthURL("nonsense"); err == nil {
		t.Error("expected an error for an address without a port")
	}
}
