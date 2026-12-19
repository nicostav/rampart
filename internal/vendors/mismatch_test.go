package vendors

import (
	"strings"
	"testing"
)

func TestCheckMismatch(t *testing.T) {
	mt := "../../testdata/samples/mt_hq.rsc"
	ops := "../../testdata/samples/opnsense_branch.xml"
	if err := CheckMismatch("mikrotik", []string{mt}); err != nil {
		t.Errorf("matching vendor: %v", err)
	}
	err := CheckMismatch("mikrotik", []string{ops})
	if err == nil || !strings.Contains(err.Error(), "opnsense") {
		t.Errorf("opnsense on mikrotik: %v", err)
	}
	if err := CheckMismatch("opnsense", []string{mt}); err == nil {
		t.Error("mikrotik on opnsense accepted")
	}
	if err := CheckMismatch("nonexistent", []string{mt}); err != nil {
		t.Errorf("unknown vendor is not this check's job: %v", err)
	}
}
