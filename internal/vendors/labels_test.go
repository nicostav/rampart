package vendors

import "testing"

// Every registered vendor has a label, List is sorted by label, and Label
// falls back to the name for an unknown (legacy) vendor.
func TestVendorLabels(t *testing.T) {
	list := List()
	if len(list) != len(Names()) {
		t.Fatalf("List has %d entries, %d vendors registered", len(list), len(Names()))
	}
	for i, v := range list {
		if v.Label == "" {
			t.Errorf("vendor %q has no label", v.Name)
		}
		if Label(v.Name) != v.Label {
			t.Errorf("Label(%q) = %q, want %q", v.Name, Label(v.Name), v.Label)
		}
		if i > 0 && list[i-1].Label > v.Label {
			t.Errorf("List not sorted: %q before %q", list[i-1].Label, v.Label)
		}
	}
	if got := Label("auto"); got != "auto" {
		t.Errorf("Label(unknown) = %q, want the name", got)
	}
}
