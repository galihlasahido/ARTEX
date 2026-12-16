package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Multi-user auth over the real handler chain: the role gate (rbac.go),
// per-user session invalidation (session rows + the session cache), the
// user-management CRUD, and local-account login. g.token (signJWT) is the
// bootstrap ARTEX admin (a legacy token); a table account's token is a real
// session minted by userToken.

// doAs sends a request with an explicit bearer token (empty = none).
func (g *gateServer) doAs(t *testing.T, token, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	g.s.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// userToken mints a real session token for an existing account: it creates a
// user_sessions row and signs a session JWT bound to it, as a login would. The
// role and version arguments are kept for call-site compatibility but are no
// longer part of the token (role is resolved server-side from the user row, the
// version is the server's global password version).
func userToken(t *testing.T, g *gateServer, username, role string, version int64) string {
	t.Helper()
	_ = role
	_ = version
	u, err := g.m.pg.GetUserByUsername(username)
	if err != nil || u == nil {
		t.Fatalf("userToken: user %q not found: %v", username, err)
	}
	jti, err := newSessionID()
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(jwtTTL)
	if _, err := g.m.pg.CreateSession(jti, u.ID, exp, "test", "127.0.0.1"); err != nil {
		t.Fatalf("userToken: create session: %v", err)
	}
	tok, err := signSessionJWT(g.s.jwtKey, g.s.pwdVersion.Load(), jti, u.Username, exp)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// createTestUser makes a fresh account through the admin API and removes it when
// the test ends. Usernames are unique per run because the test database is
// shared and rows persist across runs.
func createTestUser(t *testing.T, g *gateServer, role string) (id int64, username string) {
	t.Helper()
	username = fmt.Sprintf("u%d", time.Now().UnixNano())
	code, body := g.do(t, "POST", "/api/users",
		fmt.Sprintf(`{"username":%q,"password":"Correct-horse-1","role":%q}`, username, role))
	if code != 201 {
		t.Fatalf("create %s: %d %v", username, code, body)
	}
	fid, _ := body["id"].(float64)
	id = int64(fid)
	if id == 0 {
		t.Fatalf("create %s returned no id: %v", username, body)
	}
	t.Cleanup(func() {
		_, _ = g.m.pg.DeleteUser(id)
		g.s.sessCache.revokedAll()
	})
	return id, username
}

func TestUserManagementRequiresAdmin(t *testing.T) {
	g := newGateServer(t)
	id, uname := createTestUser(t, g, roleUser)
	tok := userToken(t, g, uname, roleUser, 1)

	// A user sees their own identity but cannot touch user management.
	if code, body := g.doAs(t, tok, "GET", "/api/me", ""); code != 200 || body["role"] != roleUser || body["username"] != uname {
		t.Fatalf("GET /api/me as user: %d %v", code, body)
	}
	for _, c := range []struct {
		method, path, body string
	}{
		{"GET", "/api/users", ""},
		{"POST", "/api/users", `{"username":"zzz","password":"Correct-horse-1","role":"user"}`},
		{"PATCH", fmt.Sprintf("/api/users/%d", id), `{"role":"admin"}`},
		{"DELETE", fmt.Sprintf("/api/users/%d", id), ""},
	} {
		if code, _ := g.doAs(t, tok, c.method, c.path, c.body); code != 403 {
			t.Fatalf("%s %s as user = %d, want 403", c.method, c.path, code)
		}
	}
	// The admin can list and sees the account.
	if code, _ := g.do(t, "GET", "/api/users", ""); code != 200 {
		t.Fatalf("admin GET /api/users = %d", code)
	}
}

func TestUserRoleGatesConfigNotOperator(t *testing.T) {
	g := newGateServer(t)
	_, uname := createTestUser(t, g, roleUser)
	tok := userToken(t, g, uname, roleUser, 1)

	// Admin-only config writes, logs and management are refused with 403 (never
	// 401, which would log the operator out).
	for _, c := range []struct{ method, path, body string }{
		{"PUT", "/api/settings", `{"auto_approve_default":true}`},
		{"GET", "/api/logs", ""},
		{"POST", "/api/intercept/rules", `{"pattern":"x"}`},
		{"PUT", "/api/chat-bridges/telegram", `{"enabled":false}`},
		{"GET", "/api/mobile-node", ""},
		{"POST", "/api/mobile-node/token", ""},
	} {
		if code, _ := g.doAs(t, tok, c.method, c.path, c.body); code != 403 {
			t.Fatalf("%s %s as user = %d, want 403", c.method, c.path, code)
		}
	}

	// A config read stays open to the operator.
	for _, path := range []string{"/api/settings", "/api/chat-bridges"} {
		if code, _ := g.doAs(t, tok, "GET", path, ""); code != 200 {
			t.Fatalf("GET %s as user = %d, want 200", path, code)
		}
	}

	// Operator work is allowed: listing tasks and reaching an approval decision
	// (a missing id errors, but never with 403).
	if code, _ := g.doAs(t, tok, "GET", "/api/tasks", ""); code != 200 {
		t.Fatalf("GET /api/tasks as user = %d, want 200", code)
	}
	if code, _ := g.doAs(t, tok, "POST", "/api/intercept/pending/999999/decide", `{"decision":"allowed"}`); code == 403 {
		t.Fatal("approval decide as user = 403, want operator access (any non-403)")
	}
}

func TestDeactivateEndsLiveSession(t *testing.T) {
	g := newGateServer(t)
	id, uname := createTestUser(t, g, roleUser)
	tok := userToken(t, g, uname, roleUser, 1)

	if code, _ := g.doAs(t, tok, "GET", "/api/me", ""); code != 200 {
		t.Fatalf("live session before deactivate = %d, want 200", code)
	}
	if code, _ := g.do(t, "PATCH", fmt.Sprintf("/api/users/%d", id), `{"active":false}`); code != 200 {
		t.Fatalf("deactivate = %d, want 200", code)
	}
	if code, _ := g.doAs(t, tok, "GET", "/api/me", ""); code != 401 {
		t.Fatalf("session after deactivate = %d, want 401", code)
	}
}

func TestDemoteEndsLiveAdminSession(t *testing.T) {
	g := newGateServer(t)
	id, uname := createTestUser(t, g, roleAdmin)
	tok := userToken(t, g, uname, roleAdmin, 1)

	if code, _ := g.doAs(t, tok, "GET", "/api/users", ""); code != 200 {
		t.Fatalf("admin user listing = %d, want 200", code)
	}
	// Demote bumps pwd_version; the old admin token no longer validates.
	if code, _ := g.do(t, "PATCH", fmt.Sprintf("/api/users/%d", id), `{"role":"user"}`); code != 200 {
		t.Fatalf("demote = %d, want 200", code)
	}
	if code, _ := g.doAs(t, tok, "GET", "/api/me", ""); code != 401 {
		t.Fatalf("stale admin token after demote = %d, want 401", code)
	}
}

func TestCreateUserValidation(t *testing.T) {
	g := newGateServer(t)
	_, uname := createTestUser(t, g, roleUser)
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"reserved", `{"username":"ARTEX","password":"Correct-horse-1","role":"admin"}`, 400},
		{"short password", `{"username":"shortpw","password":"abc","role":"user"}`, 400},
		{"not complex", `{"username":"weakcx","password":"alllowercaseword","role":"user"}`, 400},
		{"bad role", `{"username":"badrole","password":"Correct-horse-1","role":"root"}`, 400},
		{"duplicate", fmt.Sprintf(`{"username":%q,"password":"Correct-horse-1","role":"user"}`, uname), 409},
	} {
		if code, body := g.do(t, "POST", "/api/users", c.body); code != c.want {
			t.Fatalf("%s: %d %v, want %d", c.name, code, body, c.want)
		}
	}
}

func TestChangeOwnPasswordInvalidatesOldToken(t *testing.T) {
	g := newGateServer(t)
	_, uname := createTestUser(t, g, roleUser)
	tok := userToken(t, g, uname, roleUser, 1)

	if code, _ := g.doAs(t, tok, "POST", "/api/auth/change-password",
		`{"old_password":"Correct-horse-1","new_password":"Correct-horse-2"}`); code != 200 {
		t.Fatalf("change own password = %d, want 200", code)
	}
	// The old session (version 1) is dead; a version-2 token is valid.
	if code, _ := g.doAs(t, tok, "GET", "/api/me", ""); code != 401 {
		t.Fatalf("old token after password change = %d, want 401", code)
	}
	if code, _ := g.doAs(t, userToken(t, g, uname, roleUser, 2), "GET", "/api/me", ""); code != 200 {
		t.Fatalf("new-version token = %d, want 200", code)
	}
	// A wrong current password is refused with 403, not 401 (a failed re-check
	// on a valid session, matching the ARTEX path).
	if code, _ := g.doAs(t, userToken(t, g, uname, roleUser, 2), "POST", "/api/auth/change-password",
		`{"old_password":"wrong-wrong-wrong","new_password":"Correct-horse-3"}`); code != 403 {
		t.Fatalf("wrong current password = %d, want 403", code)
	}
}

// Local-account login over POST /api/auth/login: the right password mints a
// token, a wrong one and a deactivated account both answer 401.
func TestLoginUserLocalAccount(t *testing.T) {
	g := newGateServer(t)
	id, uname := createTestUser(t, g, roleUser)

	login := func(password string) (int, map[string]any) {
		return g.doAs(t, "", "POST", "/api/auth/login",
			fmt.Sprintf(`{"username":%q,"password":%q}`, uname, password))
	}
	if code, body := login("Correct-horse-1"); code != 200 || body["token"] == nil {
		t.Fatalf("login with right password = %d %v, want 200 + token", code, body)
	}
	if code, _ := login("Wrong-horse-9"); code != 401 {
		t.Fatalf("login with wrong password = %d, want 401", code)
	}
	if code, _ := g.do(t, "PATCH", fmt.Sprintf("/api/users/%d", id), `{"active":false}`); code != 200 {
		t.Fatalf("deactivate = %d, want 200", code)
	}
	// A disabled account with the right password is refused with 403: the
	// session cannot be created for a disabled user (issueSession →
	// ErrUserDisabled). Reaching 403 already required the correct password, so
	// this does not help enumeration.
	if code, _ := login("Correct-horse-1"); code != 403 {
		t.Fatalf("login while deactivated = %d, want 403", code)
	}
	// A wrong password on the disabled account still answers 401, identical to
	// any other bad login: the disabled check runs inside issueSession, after
	// the bcrypt compare, so disabled accounts are not enumerable.
	if code, _ := login("Wrong-horse-9"); code != 401 {
		t.Fatalf("wrong password while deactivated = %d, want 401 (not enumerable)", code)
	}
}
