package vendors

import (
	"fmt"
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

// maxLogicalLine bounds a joined logical line (RouterOS continuations,
// FortiOS multi-line quoted strings) so hostile input cannot build an
// unbounded buffer.
const maxLogicalLine = 1 << 20

// countUnescapedQuotes mirrors Python's len(re.findall(r'(?<!\\)"', buf)) % 2.
// prev is the byte before s in the joined buffer (0 when s starts the buffer);
// it decides whether a quote at s[0] is escaped across a line join.
func countUnescapedQuotes(s string, prev byte) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '"' {
			continue
		}
		p := prev
		if i > 0 {
			p = s[i-1]
		}
		if p != '\\' {
			n++
		}
	}
	return n
}

// fgLogicalLines joins lines wrapped inside a quoted string.
//
// The quote parity is tracked incrementally (only the newly appended line is
// scanned) and the buffer is a strings.Builder. Rescanning and re-copying the
// whole buffer on every line was quadratic: a single stray '"' made the rest
// of the file one growing buffer (~1 MB took ~20 s). An open quote that has
// swallowed more than maxLogicalLine bytes is flushed as a line.
func fgLogicalLines(text string) []string {
	var out []string
	var buf strings.Builder
	quotes := 0
	var last byte // last byte of buf (0 when empty)
	for _, raw := range strings.Split(text, "\n") {
		raw = strings.TrimRight(raw, "\r")
		quotes += countUnescapedQuotes(raw, last)
		buf.WriteString(raw)
		if len(raw) > 0 {
			last = raw[len(raw)-1]
		}
		if quotes%2 == 1 && buf.Len() <= maxLogicalLine {
			continue
		}
		out = append(out, buf.String())
		buf.Reset()
		quotes, last = 0, 0
	}
	if buf.Len() > 0 {
		out = append(out, buf.String())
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
		case "set", "select":
			if len(stack) > 0 && len(args) > 0 {
				stack[len(stack)-1].node.Settings[args[0]] = args[1:]
			}
		case "append":
			// append <key> <values…>: add to a multi-value setting
			if len(stack) > 0 && len(args) > 0 {
				st := stack[len(stack)-1].node.Settings
				st[args[0]] = append(slices.Clone(st[args[0]]), args[1:]...)
			}
		case "unselect":
			// unselect <key> <values…>: remove values from a multi-value setting
			if len(stack) > 0 && len(args) > 0 {
				st := stack[len(stack)-1].node.Settings
				var kept []string
				for _, v := range st[args[0]] {
					if !slices.Contains(args[1:], v) {
						kept = append(kept, v)
					}
				}
				st[args[0]] = kept
			}
		case "unset":
			if len(stack) > 0 && len(args) > 0 {
				delete(stack[len(stack)-1].node.Settings, args[0])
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
	return redactSecrets(out)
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
		val := strings.Join(s[k], " ")
		if isSecretKey(k) {
			val = redacted
		}
		parts = append(parts, k+"="+val)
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

// fgFlattenVdoms makes a multi-VDOM export readable: its sections sit under
// `config global` (shared: interfaces, admin settings) and `config vdom` /
// `edit <name>` (firewall policies, objects, VPN, routes), so the builder, which
// reads top-level sections, would otherwise see nothing. One firewall entry is one
// site, so a single VDOM is analysed - the one with the most firewall policies
// (root on a tie) - and the warning names every other VDOM that was left out.
// Top-level sections that already exist are never replaced.
func fgFlattenVdoms(tree *fgTree) []string {
	var warnings []string
	if g, ok := tree.nodes["global"]; ok {
		for _, path := range g.subOrder {
			if _, exists := tree.nodes[path]; !exists {
				tree.nodes[path] = g.sub[path]
			}
		}
	}
	v, ok := tree.nodes["vdom"]
	if !ok {
		return warnings
	}
	type cand struct {
		name     string
		policies int
	}
	var cands []cand
	for _, e := range v.entriesInOrder() {
		n := 0
		if p := e.Node.sub["firewall policy"]; p != nil {
			n = len(p.entryOrder)
		}
		if len(e.Node.sub) > 0 {
			cands = append(cands, cand{e.Name, n})
		}
	}
	if len(cands) == 0 {
		return warnings
	}
	best := 0
	for i, c := range cands {
		if c.policies > cands[best].policies || (c.policies == cands[best].policies && c.name == "root" && cands[best].name != "root") {
			best = i
		}
	}
	chosen := v.entries[cands[best].name]
	for _, path := range chosen.subOrder {
		if _, exists := tree.nodes[path]; !exists {
			tree.nodes[path] = chosen.sub[path]
		}
	}
	if len(cands) > 1 {
		var others []string
		for i, c := range cands {
			if i != best {
				others = append(others, fmt.Sprintf("%s (%d policies)", c.name, c.policies))
			}
		}
		warnings = append(warnings, fmt.Sprintf("Multi-VDOM export: analysed VDOM %q (%d policies); not analysed: %s. Add each VDOM as its own firewall by exporting it separately.",
			cands[best].name, cands[best].policies, strings.Join(others, ", ")))
	} else {
		warnings = append(warnings, fmt.Sprintf("VDOM export: analysed VDOM %q (%d policies).", cands[best].name, cands[best].policies))
	}
	return warnings
}
