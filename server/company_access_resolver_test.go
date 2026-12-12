package server

import "testing"

// TestChatCompanyAccessForOwner locks the owner→visibility mapping for task-less
// chat runs: the ARTEX bootstrap and any admin user see every company; a regular
// user sees only its own; an empty owner (legacy/unowned, reachable only by an
// admin or a system trigger) resolves to the bootstrap, never to a privileged
// view a non-admin could inherit.
func TestChatCompanyAccessForOwner(t *testing.T) {
	s := &Server{m: &Manager{}} // nil PG → GroupsForUser skipped
	s.userCache = map[string]userRec{
		"adminuser": {id: 1, role: roleAdmin, active: true},
		"bob":       {id: 2, role: roleUser, active: true},
	}

	cases := []struct {
		owner     string
		wantAdmin bool
		wantOwner string
	}{
		{"", true, bootstrapAdmin},             // unowned → bootstrap (admin-only reach)
		{bootstrapAdmin, true, bootstrapAdmin}, // "ARTEX" super-admin
		{"ARTEX", true, bootstrapAdmin},        // case-insensitive bootstrap
		{"adminUser", true, "adminUser"},       // an admin user sees all, owns under its name
		{"bob", false, "bob"},                  // a regular user: own companies only
		{"ghost", false, "ghost"},              // unknown user: non-admin, own name
	}
	for _, c := range cases {
		got := s.chatCompanyAccessForOwner(c.owner)
		if got.Admin != c.wantAdmin || got.Owner != c.wantOwner {
			t.Errorf("chatCompanyAccessForOwner(%q) = {Admin:%v Owner:%q}, want {Admin:%v Owner:%q}",
				c.owner, got.Admin, got.Owner, c.wantAdmin, c.wantOwner)
		}
	}
}
