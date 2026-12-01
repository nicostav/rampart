package server

import (
	"os"
	"strings"
	"testing"
)

// testScryptN is far below the production cost: nearly every test hashes a
// password (admin setup, logins, user creation) and the production N=2^15 made
// this package take minutes under -race. TestProductionScryptCost pins the
// production value.
const testScryptN = 1 << 4

func TestMain(m *testing.M) {
	scryptN = testScryptN
	// dummyHash was computed at package init with the production cost.
	dummyHash, _ = hashPassword("rampart-dummy-password")
	os.Exit(m.Run())
}

// TestProductionScryptCost guards against the test shortcut leaking into the
// shipped default: the cost a fresh process uses must stay at 2^15.
func TestProductionScryptCost(t *testing.T) {
	const want = 1 << 15
	saved := scryptN
	t.Cleanup(func() { scryptN = saved })
	scryptN = productionScryptN
	if productionScryptN != want {
		t.Fatalf("productionScryptN = %d, want %d", productionScryptN, want)
	}
	h, err := hashPassword("x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "scrypt$32768$8$1$") {
		t.Fatalf("hash %q does not use the production cost", h)
	}
	if !verifyPassword("x", h) {
		t.Fatal("production-cost hash does not verify")
	}
	// a hash made at the test cost must still verify (N is read from the hash)
	scryptN = testScryptN
	low, _ := hashPassword("y")
	if !verifyPassword("y", low) {
		t.Fatal("test-cost hash does not verify")
	}
}
