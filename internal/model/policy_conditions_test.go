package model

import "testing"

func TestPolicyNewConnections(t *testing.T) {
	for _, c := range []struct {
		conds []string
		want  bool
	}{
		{nil, true},
		{[]string{"packet-mark=x"}, true},
		{[]string{"connection-state=new"}, true},
		{[]string{"connection-state=new,untracked"}, true},
		{[]string{"connection-state=established,related,untracked"}, false},
		{[]string{"connection-state=invalid"}, false},
		{[]string{"connection-state=!new"}, false},
		{[]string{"connection-state=!established,related"}, true},
	} {
		p := Policy{Conditions: c.conds}
		if got := p.NewConnections(); got != c.want {
			t.Errorf("%v: NewConnections = %v, want %v", c.conds, got, c.want)
		}
		if p.Narrowed() != (len(c.conds) > 0) {
			t.Errorf("%v: Narrowed = %v", c.conds, p.Narrowed())
		}
	}
}
