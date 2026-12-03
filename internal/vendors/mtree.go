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
	// Named collects positional "set <name> k=v" lines (e.g. "/ip service
	// set telnet disabled=yes") per name; Settings keeps the flat merge.
	Named    map[string]map[string]string
	Children map[string]*mtNode
}

func newMtNode() *mtNode {
	return &mtNode{Settings: map[string]string{}, Named: map[string]map[string]string{}, Children: map[string]*mtNode{}}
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
	rs := []rune(line)
	for i := 0; i < len(rs); i++ {
		ch := rs[i]
		switch {
		case q && ch == '\\' && i+1 < len(rs) && (rs[i+1] == '"' || rs[i+1] == '\\'):
			// RouterOS escapes: \" is a literal quote, \\ a literal backslash
			i++
			cur.WriteRune(rs[i])
		case ch == '"':
			q = !q
		case (ch == ' ' || ch == '\t') && !q:
			flush()
		default:
			cur.WriteRune(ch)
		}
	}
	flush()
	return out
}

func mtKV(tokens []string) map[string]string {
	d := map[string]string{}
	for _, t := range tokens {
		if t == "[" || t == "]" || t == "find" {
			continue // `set [ find default=yes ]` selector syntax, not settings
		}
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
// mtCommandWords end a section path on a one-line "/path command k=v" entry.
var mtCommandWords = map[string]bool{
	"add": true, "set": true, "remove": true, "disable": true, "enable": true,
	"move": true, "unset": true, "print": true, "comment": true, "reset": true,
	"find": true, "get": true, "edit": true,
}

// mtApply executes one "add k=v ..." / "set k=v ..." command on a node.
func mtApply(node *mtNode, tokens []string) {
	if len(tokens) == 0 {
		return
	}
	cmd, rest := tokens[0], tokens[1:]
	switch cmd {
	case "add":
		node.Entries = append(node.Entries, mtKV(rest))
	case "set":
		if len(rest) > 0 && !strings.Contains(rest[0], "=") && !strings.HasPrefix(rest[0], "[") {
			m := node.Named[rest[0]]
			if m == nil {
				m = map[string]string{}
				if node.Named == nil {
					node.Named = map[string]map[string]string{}
				}
				node.Named[rest[0]] = m
			}
			for k, v := range mtKV(rest[1:]) {
				m[k] = v
			}
		}
		for k, v := range mtKV(rest) {
			node.Settings[k] = v
		}
	}
}

func mtParseExport(text string, tree *mtNode) {
	var cur []string
	for _, raw := range mtLogicalExportLines(text) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "/") {
			// "/ip firewall filter" starts a section; "/ip firewall filter add
			// chain=input ..." is a section plus one command on the same line
			tokens := mtTokens(line[1:])
			n := 0
			for n < len(tokens) && !mtCommandWords[tokens[n]] && !strings.Contains(tokens[n], "=") {
				n++
			}
			if n == 0 || !mtSectionRE.MatchString(tokens[0]) {
				continue
			}
			cur = tokens[:n]
			node := mtNodeAt(tree, cur, true)
			mtApply(node, tokens[n:])
			continue
		}
		if cur == nil {
			continue
		}
		mtApply(mtNodeAt(tree, cur, true), mtTokens(line))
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
