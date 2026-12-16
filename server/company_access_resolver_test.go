package server

import "testing"

// TestChatCompanyAccessForOwner locks the owner→visibility mapping for task-less
// chat runs: the ARTEX bootstrap and any admin user see every company; a regular
// user sees only its own; an empty owner (legacy/unowned, reachable only by an
// admin or a system trigger) resolves to the bootstrap, never to a privileged
// view a non-admin could inherit. Admin-ness is resolved from the users table,
// so the test creates real rows.
func TestChatCompanyAccessForOwner(t *testing.T) {
	g := newGateServer(t)
	_, adminName := createTestUser(t, g, roleAdmin)
	_, bobName := createTestUser(t, g, roleUser)

	cases := []struct {
		owner     string
		wantAdmin bool
		wantOwner string
	}{
		{"", true, bootstrapAdmin},             // unowned → bootstrap (admin-only reach)
		{bootstrapAdmin, true, bootstrapAdmin}, // "ARTEX" super-admin
		{"ARTEX", true, bootstrapAdmin},        // case-insensitive bootstrap
		{adminName, true, adminName},           // an admin user sees all, owns under its name
		{bobName, false, bobName},              // a regular user: own companies only
		{"ghostuser", false, "ghostuser"},      // unknown user: non-admin, own name
	}
	for _, c := range cases {
		got := g.s.chatCompanyAccessForOwner(c.owner)
		if got.Admin != c.wantAdmin || got.Owner != c.wantOwner {
			t.Errorf("chatCompanyAccessForOwner(%q) = {Admin:%v Owner:%q}, want {Admin:%v Owner:%q}",
				c.owner, got.Admin, got.Owner, c.wantAdmin, c.wantOwner)
		}
	}
}
