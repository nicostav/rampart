package vendors

import (
	"net/netip"
	"slices"
	"testing"
)

// An alias may list other aliases by name (the Valdoran BR_MGMT_SOURCES shape),
// even before they are defined. Those entries used to be stored as unresolved
// FQDNs, so rules using the outer alias never matched any network.
func TestBsNestedAliases(t *testing.T) {
	root, err := parseBsXML(`<opnsense><aliases>
  <alias><name>OUTER</name><type>host</type><address>MID EXTRA</address></alias>
  <alias><name>MID</name><type>host</type><address>LEAF_A LEAF_B</address></alias>
  <alias><name>LEAF_A</name><type>host</type><address>10.10.0.10</address></alias>
  <alias><name>LEAF_B</name><type>network</type><address>10.10.5.0/24</address></alias>
  <alias><name>EXTRA</name><type>host</type><address>10.99.0.1</address></alias>
  <alias><name>ONLY_REF</name><type>host</type><address>LEAF_A</address></alias>
  <alias><name>SELF</name><type>host</type><address>SELF 10.1.1.1</address></alias>
</aliases></opnsense>`)
	if err != nil {
		t.Fatal(err)
	}
	o := newBsObjects(root)
	var got []string
	for _, n := range o.Nets("OUTER") {
		got = append(got, n.String())
	}
	slices.Sort(got)
	if want := []string{"10.10.0.10/32", "10.10.5.0/24", "10.99.0.1/32"}; !slices.Equal(got, want) {
		t.Errorf("OUTER nets = %v, want %v", got, want)
	}
	if n := o.Nets("ONLY_REF"); len(n) != 1 || n[0] != netip.MustParsePrefix("10.10.0.10/32") {
		t.Errorf("ONLY_REF nets = %v", n)
	}
	// a self-reference must not loop; the literal entry still resolves
	if n := o.Nets("SELF"); len(n) != 1 || n[0] != netip.MustParsePrefix("10.1.1.1/32") {
		t.Errorf("SELF nets = %v", n)
	}
}

// GeoIP/ASN/MAC/external aliases list country codes, AS numbers etc., not
// alias names: they must not turn into "undefined alias" references.
func TestBsDynamicAliasTypesAreNotReferences(t *testing.T) {
	root, err := parseBsXML(`<opnsense><aliases>
  <alias><name>GEO_BLOCK</name><type>geoip</type><content>RU
CN
KP</content></alias>
  <alias><name>MAC_LIST</name><type>mac</type><content>aa:bb:cc</content></alias>
  <alias><name>WORDS</name><type>host</type><content>NOSUCH other.example.com</content></alias>
</aliases></opnsense>`)
	if err != nil {
		t.Fatal(err)
	}
	o := newBsObjects(root)
	if d := o.describeAddress("GEO_BLOCK"); d.Kind == "group" || d.Type != "dynamic" {
		t.Errorf("geoip alias = %+v, want a dynamic object", d)
	}
	if d := o.describeAddress("MAC_LIST"); d.Type != "dynamic" {
		t.Errorf("mac alias = %+v", d)
	}
	// a bare word in a host alias with no such alias IS an unresolved reference; an FQDN is not
	if d := o.describeAddress("WORDS/NOSUCH"); d.Kind != "unknown" {
		t.Errorf("undefined alias reference = %+v, want unknown", d)
	}
	if d := o.describeAddress("WORDS/other.example.com"); d.Kind != "address" || d.Type != "fqdn" {
		t.Errorf("fqdn entry = %+v", d)
	}
}
