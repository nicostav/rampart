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
func parseBsXML(text string) (*bsNode, error) {
	text = strings.TrimPrefix(text, "\xef\xbb\xbf") // UTF-8 BOM
	dec := xml.NewDecoder(strings.NewReader(text))
	var stack []*bsNode
	var root *bsNode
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
			n := &bsNode{Name: t.Name.Local, Attrs: map[string]string{}}
			for _, a := range t.Attr {
				n.Attrs[a.Name.Local] = a.Value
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
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if root == nil {
		return nil, fmt.Errorf("no root element")
	}
	return root, nil
}
