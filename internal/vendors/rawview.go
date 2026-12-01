package vendors

import "strings"

// Exported read-only views over the raw config trees, for consumers outside
// this package (the audit checks). The trees themselves stay unexported;
// Ctx.Raw carries them as `any` and these helpers type-assert.

// MtSection is a view of one RouterOS export node: `set` key/values plus the
// ordered `add` entries.
type MtSection struct {
	Settings map[string]string
	Entries  []map[string]string
	// Named: positional "set <name> k=v" lines keyed by name
	Named map[string]map[string]string
}

// MtLookup returns the section at path within a raw tree (Ctx.Raw).
// A nil/unknown raw yields an empty section — checks simply find nothing.
func MtLookup(raw any, path ...string) MtSection {
	t, _ := raw.(*mtNode)
	if t == nil {
		return MtSection{Settings: map[string]string{}}
	}
	n := mtSec(t, path...)
	return MtSection{Settings: n.Settings, Entries: n.Entries, Named: n.Named}
}

// ParseMtExport parses RouterOS /export text into a raw tree (for tests and
// for Ctx.Raw).
func ParseMtExport(text string) any {
	t := newMtNode()
	mtParseExport(text, t)
	return t
}

// FgEntry is one named entry of a FortiGate config section.
type FgEntry struct {
	Name     string
	Settings map[string][]string
}

// FgSection is a view of one FortiGate config section.
type FgSection struct {
	Settings map[string][]string
	Entries  []FgEntry
}

// FgLookup returns the section at path within a raw tree (Ctx.Raw).
func FgLookup(raw any, path string) FgSection {
	t, _ := raw.(*fgTree)
	if t == nil {
		return FgSection{Settings: map[string][]string{}}
	}
	n := t.section(path)
	out := FgSection{Settings: n.Settings}
	for _, e := range n.entriesInOrder() {
		out.Entries = append(out.Entries, FgEntry{Name: e.Name, Settings: e.Node.Settings})
	}
	return out
}

// ParseFgConfig parses a FortiGate config text into a raw tree.
func ParseFgConfig(text string) any {
	t := newFgTree()
	fgParseConfig(text, t)
	return t
}

// BsEntry is a read-only view of one pfSense/OPNsense config.xml node.
type BsEntry struct {
	n *bsNode
}

// Name/Text are the element name and trimmed text.
func (e BsEntry) Name() string {
	if e.n == nil {
		return ""
	}
	return e.n.Name
}
func (e BsEntry) Text() string {
	if e.n == nil {
		return ""
	}
	return strings.TrimSpace(e.n.Text)
}
func (e BsEntry) Attr(k string) string {
	if e.n == nil {
		return ""
	}
	return e.n.Attrs[k]
}

// Val returns the trimmed text of the first child at path ("" when absent).
func (e BsEntry) Val(path ...string) string { return e.n.val(path...) }

// Has reports whether the element at path exists (empty elements count).
func (e BsEntry) Has(path ...string) bool { return e.n.has(path...) }

// Kids returns the children named name ("" = all), in document order.
func (e BsEntry) Kids(name string) []BsEntry {
	if e.n == nil {
		return nil
	}
	var out []BsEntry
	for _, c := range e.n.kids(name) {
		out = append(out, BsEntry{c})
	}
	return out
}

// BsLookup returns the element at path within a raw tree (Ctx.Raw).
// A nil/unknown raw yields an empty entry — checks simply find nothing.
func BsLookup(raw any, path ...string) BsEntry {
	t, _ := raw.(*bsNode)
	if t == nil {
		return BsEntry{}
	}
	return BsEntry{t.at(path...)}
}

// PanLookup returns the element at path within a PAN-OS raw tree (Ctx.Raw).
// PAN-OS reuses the XML tree of pfSense/OPNsense, so the result is a BsEntry:
// list items are <entry name="…"> children (Kids("entry") + Attr("name")) and
// lists of values are <member> children (Kids("member") + Text()). A nil or
// foreign raw tree yields an empty entry — checks simply find nothing.
func PanLookup(raw any, path ...string) BsEntry { return BsLookup(raw, path...) }

// ParseBsXML parses a pfSense/OPNsense config.xml document into a raw tree
// (for tests and for Ctx.Raw).
func ParseBsXML(text string) (any, error) {
	return parseBsXML(text)
}
