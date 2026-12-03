package vendors

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// pfSense / OPNsense config.xml parsing. Both share the same schema (OPNsense
// forked from pfSense), so one tree reader serves both vendors; the root
// element (<pfsense> vs <opnsense>) selects the flavor.
//
// bsNode keeps children in document order (rule seq, alias order, …) — like
// fgNode/mtNode, order ends up in the output. Empty elements (<log/>,
// <disabled/>, <enable/>) have empty Text but exist: presence matters.

type bsNode struct {
	Name     string
	Text     string // accumulated chardata (untrimmed)
	Attrs    map[string]string
	Children []*bsNode
}

func (n *bsNode) child(name string) *bsNode {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (n *bsNode) kids(name string) []*bsNode {
	if n == nil {
		return nil
	}
	if name == "" { // all children
		return n.Children
	}
	var out []*bsNode
	for _, c := range n.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// at walks the first-child chain; nil when any hop is missing.
func (n *bsNode) at(path ...string) *bsNode {
	cur := n
	for _, p := range path {
		cur = cur.child(p)
		if cur == nil {
			return nil
		}
	}
	return cur
}

// val is the trimmed text of the first child at path ("" when absent).
func (n *bsNode) val(path ...string) string {
	c := n.at(path...)
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.Text)
}

// has reports whether the element at path exists (empty elements count).
func (n *bsNode) has(path ...string) bool {
	return n.at(path...) != nil
}

// parseBsXML parses one config.xml document into a tree rooted at the
// document element (<pfsense …> or <opnsense …>).
//
// The input is untrusted (uploaded by any logged-in user), so the tree is
// bounded: real pfSense/OPNsense exports nest ~10 levels and hold well under
// 100k elements. Without limits a file of "<a/>" repeated yields millions of
// nodes (and a map per node) and exhausts memory, and "Text +=" on a node whose
// text is split by many comments/CDATA sections was quadratic.
var (
	maxBsDepth = 64 // vars (not consts) so tests can lower them
	maxBsNodes = 1_000_000
)

func parseBsXML(text string) (*bsNode, error) {
	text = strings.TrimPrefix(text, "\xef\xbb\xbf") // UTF-8 BOM
	dec := xml.NewDecoder(strings.NewReader(text))
	dec.CharsetReader = bsCharsetReader
	var stack []*bsNode
	var texts []*strings.Builder // parallel to stack; nil until a node gets text
	var root *bsNode
	nodes := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if nodes++; nodes > maxBsNodes {
				return nil, fmt.Errorf("config.xml has more than %d elements", maxBsNodes)
			}
			if len(stack) >= maxBsDepth {
				return nil, fmt.Errorf("config.xml is nested deeper than %d levels", maxBsDepth)
			}
			n := &bsNode{Name: t.Name.Local}
			if len(t.Attr) > 0 { // most elements have none: don't allocate a map each
				n.Attrs = make(map[string]string, len(t.Attr))
				for _, a := range t.Attr {
					n.Attrs[a.Name.Local] = a.Value
				}
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, fmt.Errorf("multiple root elements")
				}
				root = n
			} else {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, n)
			}
			stack = append(stack, n)
			texts = append(texts, nil)
		case xml.CharData:
			if len(stack) > 0 {
				i := len(stack) - 1
				if texts[i] == nil {
					texts[i] = &strings.Builder{}
				}
				texts[i].Write(t)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				i := len(stack) - 1
				if texts[i] != nil {
					stack[i].Text = texts[i].String()
				}
				stack, texts = stack[:i], texts[:i]
			}
		}
	}
	if root == nil {
		return nil, fmt.Errorf("no root element")
	}
	return root, nil
}

// bsCharsetReader accepts the single-byte encodings an export may declare
// (ISO-8859-1 / windows-1252, mapped as Latin-1) and rejects the rest with a
// clear message instead of encoding/xml's generic one.
func bsCharsetReader(label string, in io.Reader) (io.Reader, error) {
	switch strings.ToLower(label) {
	case "iso-8859-1", "latin1", "latin-1", "windows-1252", "us-ascii", "ascii":
		b, err := io.ReadAll(in)
		if err != nil {
			return nil, err
		}
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		return strings.NewReader(string(r)), nil
	}
	return nil, fmt.Errorf("config.xml declares encoding %q; convert it to UTF-8 and upload again", label)
}
