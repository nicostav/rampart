package vendors

import "testing"

func TestMtConfigDate(t *testing.T) {
	cases := map[string]string{
		"# 2026-11-23 11:58:24 by RouterOS 7.25\n/system identity\n": "2026-11-23",
		"# jan/02/2026 10:00:00 by RouterOS 6.49\n":                  "2026-01-02",
		"# RouterOS v7 export - HQ (synthetic test data)\n":          "",
		"": "",
	}
	for in, want := range cases {
		if got := mtConfigDate(in); got != want {
			t.Errorf("mtConfigDate(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBsConfigDate(t *testing.T) {
	for _, tc := range []struct{ xml, want string }{
		{`<pfsense><revision><time>1700000000</time></revision></pfsense>`, "2023-11-14"},
		{`<opnsense><revision><time>1700000000.1234</time></revision></opnsense>`, "2023-11-14"},
		{`<pfsense><version>24.11</version></pfsense>`, ""},
	} {
		tree, err := parseBsXML(tc.xml)
		if err != nil {
			t.Fatal(err)
		}
		if got := bsConfigDate(tree); got != tc.want {
			t.Errorf("bsConfigDate(%s) = %q, want %q", tc.xml, got, tc.want)
		}
	}
}
