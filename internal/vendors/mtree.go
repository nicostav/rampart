package vendors

import (
	"regexp"
	"strings"
)

// RouterOS /export parsing (port of the top of vendors/mikrotik.py).

var mtSectionRE = regexp.MustCompile(`^[\w-]+$`)
var mtSectionLineRE = regexp.MustCompile(`^/\w[\w-]*(\s|$)`)

// mtNode: nested tree by path parts; entries keep append order.
type mtNode struct {
	Settings map[string]string
	Entries  []map[string]string
	Children map[string]*mtNode
}

func newMtNode() *mtNode {
	return &mtNode{Settings: map[string]string{}, Children: map[string]*mtNode{}}
}

func mtNodeAt(tree *mtNode, parts []string, create bool) *mtNode {
	node := tree
	for _, part := range parts {
		if create {
			ch, ok := node.Children[part]
			if !ok {
				ch = newMtNode()
				node.Children[part] = ch
			}
			node = ch
		} else {
			ch, ok := node.Children[part]
			if !ok {
				return nil
			}
			node = ch
		}
	}
	return node
}

// mtSec is sec(tree, *path): the node or an empty one.
func mtSec(tree *mtNode, path ...string) *mtNode {
	if n := mtNodeAt(tree, path, false); n != nil {
		return n
	}
	return newMtNode()
}

// mtTokens splits on whitespace, honoring double quotes.
func mtTokens(line string) []string {
	var out []string
	cur := strings.Builder{}
	q := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, ch := range line {
		if ch == '"' {
			q = !q
		} else if (ch == ' ' || ch == '\t') && !q {
			flush()
		} else {
			cur.WriteRune(ch)
		}
	}
	flush()
	return out
}

func mtKV(tokens []string) map[string]string {
	d := map[string]string{}
	for _, t := range tokens {
		k, v, _ := strings.Cut(t, "=")
		d[k] = v
	}
	return d
}

// mtLogicalExportLines joins backslash continuations WITHOUT inserting a
// space (gotcha: wraps can happen mid-token, e.g. "in-interface-list=\" + NL +
// "CLIENT" must become "in-interface-list=CLIENT").
//
// The joined line is built in a strings.Builder: repeated string
// concatenation copied the growing buffer on every continuation line, which is
// quadratic (a ~1 MB file of "\"-terminated lines took seconds). A joined line
// that grows past maxLogicalLine is flushed as-is so a hostile export cannot
// build an unbounded line either.
func mtLogicalExportLines(text string) []string {
	var out []string
	var buf strings.Builder
	for _, raw := range strings.Split(text, "\n") {
		s := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if strings.HasSuffix(s, `\`) && !strings.HasSuffix(s, `\\`) {
			buf.WriteString(s[:len(s)-1])
			if buf.Len() > maxLogicalLine {
				out = append(out, buf.String())
				buf.Reset()
			}
			continue
		}
		buf.WriteString(s)
		out = append(out, buf.String())
		buf.Reset()
	}
	if buf.Len() > 0 {
		out = append(out, buf.String())
	}
	return out
}

// mtParseExport merges a RouterOS /export text into tree.
func mtParseExport(text string, tree *mtNode) {
	var cur []string
	for _, raw := range mtLogicalExportLines(text) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "/") {
			parts := strings.Fields(line[1:])
			if len(parts) == 0 || !mtSectionRE.MatchString(parts[0]) {
				continue
			}
			cur = parts
			mtNodeAt(tree, cur, true)
			continue
		}
		if cur == nil {
			continue
		}
		tokens := mtTokens(line)
		if len(tokens) == 0 {
			continue
		}
		cmd, rest := tokens[0], tokens[1:]
		node := mtNodeAt(tree, cur, true)
		switch cmd {
		case "add":
			node.Entries = append(node.Entries, mtKV(rest))
		case "set":
			for k, v := range mtKV(rest) {
				node.Settings[k] = v
			}
		}
	}
}

func mtSplitList(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}
