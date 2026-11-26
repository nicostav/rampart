package vendors

import (
	"reflect"
	"strings"
	"testing"
)

func mtFilterEntries(t *testing.T, export string) []map[string]string {
	t.Helper()
	tree := newMtNode()
	mtParseExport(export, tree)
	n := mtNodeAt(tree, []string{"ip", "firewall", "filter"}, false)
	if n == nil {
		return nil
	}
	return n.Entries
}

func TestMikrotikOneLineSectionAdd(t *testing.T) {
	got := mtFilterEntries(t, "/ip firewall filter add chain=input action=drop comment=\"two words\"\n"+
		"/ip firewall filter\nadd chain=forward action=accept\n")
	if len(got) != 2 {
		t.Fatalf("entries = %v, want both the one-line and the normal add", got)
	}
	if got[0]["chain"] != "input" || got[0]["comment"] != "two words" || got[1]["chain"] != "forward" {
		t.Errorf("entries = %v", got)
	}
	// the bogus path from the old parser must not exist
	tree := newMtNode()
	mtParseExport("/ip firewall filter add chain=input\n", tree)
	if mtNodeAt(tree, []string{"ip", "firewall", "filter", "add"}, false) != nil {
		t.Error("command word was taken as part of the section path")
	}
}

func TestMikrotikOneLineSet(t *testing.T) {
	tree := newMtNode()
	mtParseExport("/system identity set name=MT-1\n/ip dns set servers=1.1.1.1,9.9.9.9\n", tree)
	if n := mtNodeAt(tree, []string{"system", "identity"}, false); n == nil || n.Settings["name"] != "MT-1" {
		t.Errorf("identity = %+v", n)
	}
	if n := mtNodeAt(tree, []string{"ip", "dns"}, false); n == nil || n.Settings["servers"] != "1.1.1.1,9.9.9.9" {
		t.Errorf("dns = %+v", n)
	}
}

func TestMikrotikTokensEscapedQuote(t *testing.T) {
	got := mtTokens(`add comment="say \"hi\" now" name=x path="C:\\dir"`)
	want := []string{"add", `comment=say "hi" now`, "name=x", `path=C:\dir`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tokens = %q, want %q", got, want)
	}
	// plain quotes are unchanged
	if got := mtTokens(`add name="a b" x=1`); !reflect.DeepEqual(got, []string{"add", "name=a b", "x=1"}) {
		t.Errorf("tokens = %q", got)
	}
}

func fgParse(text string) *fgTree {
	tree := newFgTree()
	fgParseConfig(text, tree)
	return tree
}

func TestFortiOSAppendUnsetSelect(t *testing.T) {
	tree := fgParse(`config firewall policy
    edit 1
        set srcaddr "a" "b"
        append srcaddr "c"
        set service "HTTP"
        unset service
        set dstaddr "x" "y" "z"
        unselect dstaddr "y"
        set comment "keep"
    next
    edit 2
        set srcaddr "a"
        select srcaddr "p" "q"
    next
end
`)
	pol := tree.nodes["firewall policy"]
	if pol == nil {
		t.Fatal("no policy node")
	}
	e1 := pol.entry("1").Settings
	if !reflect.DeepEqual(e1["srcaddr"], []string{"a", "b", "c"}) {
		t.Errorf("append: srcaddr = %v", e1["srcaddr"])
	}
	if _, ok := e1["service"]; ok {
		t.Errorf("unset: service still present: %v", e1["service"])
	}
	if !reflect.DeepEqual(e1["dstaddr"], []string{"x", "z"}) {
		t.Errorf("unselect: dstaddr = %v", e1["dstaddr"])
	}
	if !reflect.DeepEqual(e1["comment"], []string{"keep"}) {
		t.Errorf("comment = %v", e1["comment"])
	}
	if e2 := pol.entry("2").Settings; !reflect.DeepEqual(e2["srcaddr"], []string{"p", "q"}) {
		t.Errorf("select: srcaddr = %v", e2["srcaddr"])
	}
}

func TestDetectUnknownIsAnError(t *testing.T) {
	p := writeTemp(t, "junk.txt", "this is not a firewall config\njust some prose\n")
	if v, err := Detect([]string{p}); err == nil {
		t.Fatalf("Detect(junk) = %q, want an error", v)
	} else if !strings.Contains(err.Error(), "recogni") {
		t.Errorf("error text = %v", err)
	}
	if _, err := Detect([]string{"/nonexistent/file"}); err == nil {
		t.Error("expected an error for an unreadable file")
	}
	if _, err := Detect(nil); err == nil {
		t.Error("expected an error for no files")
	}
}

func TestDetectReadsOnlyTheHead(t *testing.T) {
	// a FortiGate-looking head followed by far more data than the sniff window
	big := "#config-version=FGT60F-7.2.4-FW-build1396-230206:opmode=0:vdom=0\nconfig system global\n    set hostname \"FGT\"\nend\n" +
		strings.Repeat("# filler line to push the file well past the sniff window\n", 8000)
	p := writeTemp(t, "big.conf", big)
	if len(big) <= sniffBytes {
		t.Fatal("fixture too small")
	}
	v, err := Detect([]string{p})
	if err != nil || v != "fortigate" {
		t.Fatalf("Detect = %q, %v", v, err)
	}
}
