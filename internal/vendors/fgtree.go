package vendors

import (
	"regexp"
	"slices"
	"strings"
)

// FortiOS "config / edit / set / next / end" export parsing
// (port of the top of vendors/fortigate.py).

var (
	fgPromptRE = regexp.MustCompile(`^(\S+) # ?(.*)$`)
	fgTokenRE  = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|(\S+)`)
)

// fgNode is one node of the parsed config tree. Entries and Sub keep
// insertion order (Python dicts are ordered and the order ends up in the
// output: policy seq, zone order, ...).
type fgNode struct {
	Settings   map[string][]string
	entries    map[string]*fgNode
	entryOrder []string
	sub        map[string]*fgNode
	subOrder   []string
}

func newFgNode() *fgNode {
	return &fgNode{Settings: map[string][]string{}, entries: map[string]*fgNode{}, sub: map[string]*fgNode{}}
}

func (n *fgNode) entry(name string) *fgNode {
	if e, ok := n.entries[name]; ok {
		return e
	}
	e := newFgNode()
	n.entries[name] = e
	n.entryOrder = append(n.entryOrder, name)
	return e
}

func (n *fgNode) subNode(path string) *fgNode {
	if s, ok := n.sub[path]; ok {
		return s
	}
	s := newFgNode()
	n.sub[path] = s
	n.subOrder = append(n.subOrder, path)
	return s
}

type fgNamed struct {
	Name string
	Node *fgNode
}

func (n *fgNode) entriesInOrder() []fgNamed {
	out := make([]fgNamed, 0, len(n.entryOrder))
	for _, k := range n.entryOrder {
		out = append(out, fgNamed{k, n.entries[k]})
	}
	return out
}

func (n *fgNode) subGet(path string) *fgNode { return n.sub[path] }

// fgTree: top-level map keyed by the full section path ("firewall policy").
type fgTree struct {
	nodes map[string]*fgNode
}

func newFgTree() *fgTree { return &fgTree{nodes: map[string]*fgNode{}} }

func (t *fgTree) section(path string) *fgNode {
	if n, ok := t.nodes[path]; ok {
		return n
	}
	return newFgNode()
}

func fgTokenize(line string) []string {
	var out []string
	for _, m := range fgTokenRE.FindAllStringSubmatch(line, -1) {
		if m[2] != "" {
			out = append(out, m[2])
		} else {
			out = append(out, strings.ReplaceAll(m[1], `\"`, `"`))
		}
	}
	return out
}

// countUnescapedQuotes mirrors Python's len(re.findall(r'(?<!\\)"', buf)) % 2.
func countUnescapedQuotes(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '"' && (i == 0 || s[i-1] != '\\') {
			n++
		}
	}
	return n
}

// fgLogicalLines joins lines wrapped inside a quoted string.
func fgLogicalLines(text string) []string {
	var out []string
	buf := ""
	for _, raw := range strings.Split(text, "\n") {
		raw = strings.TrimRight(raw, "\r")
		if buf != "" {
			buf += raw
		} else {
			buf = raw
		}
		if countUnescapedQuotes(buf)%2 == 1 {
			continue
		}
		out = append(out, buf)
		buf = ""
	}
	if buf != "" {
		out = append(out, buf)
	}
	return out
}

// fgParseConfig merges a FortiOS export into the tree; returns hostname (first
// prompt seen wins, like Python's setdefault).
func fgParseConfig(text string, tree *fgTree) string {
	hostname := ""
	type frame struct {
		node *fgNode
		kind string // "config" | "edit"
	}
	var stack []frame
	for _, line := range fgLogicalLines(text) {
		stripped := strings.TrimSpace(line)
		if m := fgPromptRE.FindStringSubmatch(stripped); m != nil && !strings.HasPrefix(line, " ") {
			if hostname == "" {
				hostname = m[1]
			}
			continue
		}
		tokens := fgTokenize(stripped)
		if len(tokens) == 0 {
			continue
		}
		cmd, args := tokens[0], tokens[1:]
		switch cmd {
		case "config":
			path := strings.Join(args, " ")
			var node *fgNode
			if len(stack) == 0 {
				if n, ok := tree.nodes[path]; ok {
					node = n
				} else {
					node = newFgNode()
					tree.nodes[path] = node
				}
			} else {
				node = stack[len(stack)-1].node.subNode(path)
			}
			stack = append(stack, frame{node, "config"})
		case "edit":
			if len(stack) == 0 {
				continue
			}
			name := ""
			if len(args) > 0 {
				name = args[0]
			}
			node := stack[len(stack)-1].node.entry(name)
			stack = append(stack, frame{node, "edit"})
		case "next":
			if len(stack) > 0 && stack[len(stack)-1].kind == "edit" {
				stack = stack[:len(stack)-1]
			}
		case "end":
			if len(stack) > 0 && stack[len(stack)-1].kind == "edit" {
				stack = stack[:len(stack)-1]
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case "set":
			if len(stack) > 0 && len(args) > 0 {
				stack[len(stack)-1].node.Settings[args[0]] = args[1:]
			}
		}
	}
	return hostname
}

// fgFirst is Python's first(settings, key, default).
func fgFirst(s map[string][]string, key string, def ...string) string {
	if v, ok := s[key]; ok && len(v) > 0 {
		return v[0]
	}
	if len(def) > 0 {
		return def[0]
	}
	return ""
}

// fgSettings converts node settings to the JSON shape (values stay lists).
func fgSettings(s map[string][]string) map[string]any {
	out := make(map[string]any, len(s))
	for k, v := range s {
		out[k] = v
	}
	return out
}

// fgFlatten joins a settings map into one deterministic "k=v k=v" string.
func fgFlatten(s map[string][]string) string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+strings.Join(s[k], " "))
	}
	return strings.Join(parts, " ")
}

// fgSettingsDeep flattens a node's own settings plus nested `config` sub-blocks
// into one map: sub-block entries become "subpath/editname" -> "k=v ..." strings.
// Used for sections with nested blocks, e.g. `vpn ipsec mode-cfg` → `config ipv4`.
func fgSettingsDeep(n *fgNode) map[string]any {
	out := fgSettings(n.Settings)
	for _, sp := range n.subOrder {
		sub := n.sub[sp]
		if flat := fgFlatten(sub.Settings); flat != "" {
			out[sp] = flat
		}
		for _, e := range sub.entriesInOrder() {
			out[sp+"/"+e.Name] = fgFlatten(e.Node.Settings)
		}
	}
	return out
}
