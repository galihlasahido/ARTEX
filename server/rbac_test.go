package server

import (
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/server/perm"
)

func testServer() *Server {
	return &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
}

// Every operatorPatterns key must be a route registered as perm.Authenticated.
// This catches drift: a pattern renamed or removed by an upstream merge, or a
// typo, stops gating silently otherwise. It also forbids listing a Public route
// (which has no role) as an operator route.
func TestOperatorPatternsAreAuthenticatedRoutes(t *testing.T) {
	perms := testServer().apiRoutes().perms
	for pattern := range operatorPatterns {
		p, ok := perms[pattern]
		if !ok {
			t.Errorf("operatorPatterns has %q, which is not a registered route", pattern)
			continue
		}
		if p != perm.Authenticated {
			t.Errorf("operatorPatterns has %q registered as %v, want Authenticated", pattern, p)
		}
	}
}

// There must be authenticated routes that are NOT operator routes, i.e. the
// allowlist really does gate something as admin-only. If this ever reached
// zero, the inversion would have silently turned into "everyone sees
// everything".
func TestAdminRoutesExist(t *testing.T) {
	perms := testServer().apiRoutes().perms
	admin := 0
	for pattern, p := range perms {
		if p == perm.Authenticated && !operatorPatterns[pattern] {
			admin++
		}
	}
	if admin == 0 {
		t.Fatal("no authenticated route requires admin; the operator allowlist gates nothing")
	}
	t.Logf("%d authenticated routes require admin", admin)
}

// authorizeAuthenticated: admin reaches every route; an operator reaches only
// operator routes; an unlisted (e.g. newly merged) route is admin-only (fail
// closed); and a request with no resolvable identity is 401.
func TestAuthorizeAuthenticatedRoleGate(t *testing.T) {
	s := testServer()

	// Pick a real operator route and a real admin route from the live table so
	// the test tracks the route set rather than hard-coded strings.
	perms := s.apiRoutes().perms
	var opRoute, adminRoute string
	for pattern, p := range perms {
		if p != perm.Authenticated {
			continue
		}
		if operatorPatterns[pattern] && opRoute == "" {
			opRoute = pattern
		}
		if !operatorPatterns[pattern] && adminRoute == "" {
			adminRoute = pattern
		}
	}
	if opRoute == "" || adminRoute == "" {
		t.Fatalf("could not find both an operator route (%q) and an admin route (%q)", opRoute, adminRoute)
	}

	operator := principal{username: "bob", role: roleUser}
	admin := principal{username: bootstrapAdmin, role: roleAdmin}

	cases := []struct {
		name    string
		id      *principal
		pattern string
		want    int // 0 = allowed (authorize returns true)
	}{
		{"admin on admin route", &admin, adminRoute, 0},
		{"admin on operator route", &admin, opRoute, 0},
		{"operator on operator route", &operator, opRoute, 0},
		{"operator on admin route", &operator, adminRoute, 403},
		{"operator on unlisted new route", &operator, "GET /api/brand-new-unlisted", 403},
		{"admin on unlisted new route", &admin, "GET /api/brand-new-unlisted", 0},
		{"no identity", nil, opRoute, 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/x", nil)
			if tc.id != nil {
				r = r.WithContext(withIdentity(r.Context(), *tc.id))
			}
			rec := httptest.NewRecorder()
			_, ok := s.authorizeAuthenticated(rec, r, tc.pattern)
			if tc.want == 0 {
				if !ok {
					t.Errorf("authorize denied (%d), want allowed", rec.Code)
				}
				return
			}
			if ok {
				t.Errorf("authorize allowed, want denied %d", tc.want)
			}
			if rec.Code != tc.want {
				t.Errorf("status %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
