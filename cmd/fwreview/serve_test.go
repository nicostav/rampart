package main

import "testing"

func TestEnvOr(t *testing.T) {
	t.Setenv("FW_TEST_ENVOR", "")
	if got := envOr("FW_TEST_ENVOR", "def"); got != "def" {
		t.Errorf("empty env: got %q, want default", got)
	}
	t.Setenv("FW_TEST_ENVOR", "0.0.0.0:9000")
	if got := envOr("FW_TEST_ENVOR", "def"); got != "0.0.0.0:9000" {
		t.Errorf("set env: got %q", got)
	}
}
