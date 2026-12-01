package vendors

import (
	"slices"
	"testing"
)

func TestMtUnmodelledConditions(t *testing.T) {
	e := map[string]string{
		"chain": "forward", "action": "accept", "protocol": "tcp", "dst-port": "443",
		"connection-state": "established,related", "packet-mark": "voip", "comment": "x",
	}
	got := mtUnmodelledConditions(e)
	want := []string{"connection-state=established,related", "packet-mark=voip"}
	if !slices.Equal(got, want) {
		t.Errorf("conditions = %v, want %v", got, want)
	}
	if got := mtUnmodelledConditions(map[string]string{"chain": "input", "action": "drop"}); got != nil {
		t.Errorf("no conditions expected, got %v", got)
	}
}
