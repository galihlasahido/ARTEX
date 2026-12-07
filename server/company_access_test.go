package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// getList sends an authenticated GET and decodes a bare JSON array response.
func getList(t *testing.T, g *gateServer, token, path string) []any {
	t.Helper()
	req := httptest.NewRequest("GET", path, strings.NewReader(""))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	g.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
	}
	var out []any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// withAdmin injects the bootstrap-admin identity a direct handler call would
// otherwise get from requireAuth, for unit tests that bypass the middleware.
func withAdmin(req *http.Request) *http.Request {
	return req.WithContext(withIdentity(req.Context(), principal{username: bootstrapAdmin, role: roleAdmin}))
}

// createCompanyAs makes a company owned by the given token's user and removes it
// when the test ends. Returns its id.
func createCompanyAs(t *testing.T, g *gateServer, token, name string) int64 {
	t.Helper()
	code, body := g.doAs(t, token, "POST", "/api/companies", fmt.Sprintf(`{"name":%q}`, name))
	if code != 201 && code != 200 {
		t.Fatalf("create company %q = %d %v", name, code, body)
	}
	fid, _ := body["id"].(float64)
	id := int64(fid)
	if id == 0 {
		t.Fatalf("create company %q returned no id: %v", name, body)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM companies WHERE id=$1`, id) })
	return id
}

// TestCompanyAccess: a 'user' sees and reaches only companies it owns; another
// user's company is a 404 (not revealed); a user cannot link another user's
// company to a task; reattribution is admin-only; admin sees all.
func TestCompanyAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)
	stamp := time.Now().UnixNano()

	aCo := createCompanyAs(t, g, aTok, fmt.Sprintf("acc-a-%d", stamp))
	bCo := createCompanyAs(t, g, bTok, fmt.Sprintf("acc-b-%d", stamp))

	// Listing is scoped: A sees its own, not B's; admin sees both.
	listIDs := func(tok string) map[int64]bool {
		t.Helper()
		out := map[int64]bool{}
		for _, it := range getList(t, g, tok, "/api/companies") {
			if m, _ := it.(map[string]any); m != nil {
				if f, ok := m["id"].(float64); ok {
					out[int64(f)] = true
				}
			}
		}
		return out
	}
	if a := listIDs(aTok); !a[aCo] || a[bCo] {
		t.Fatalf("A company list wrong: own=%v other=%v", a[aCo], a[bCo])
	}
	if b := listIDs(bTok); !b[bCo] || b[aCo] {
		t.Fatal("B sees A's company in its list")
	}
	if adm := listIDs(g.token); !adm[aCo] || !adm[bCo] {
		t.Fatal("admin does not see both companies")
	}

	// IDOR: B cannot read, re-scope, or delete A's company (404, not 403).
	aPath := "/api/companies/" + strconv.FormatInt(aCo, 10)
	if code, _ := g.doAs(t, bTok, "GET", aPath, ""); code != 404 {
		t.Fatalf("B GET A's company = %d, want 404", code)
	}
	if code, _ := g.doAs(t, bTok, "POST", aPath+"/scope", `{"scope":[{"kind":"domain","value":"x.example"}]}`); code != 404 {
		t.Fatalf("B scope A's company = %d, want 404", code)
	}
	if code, _ := g.doAs(t, bTok, "DELETE", aPath, ""); code != 404 {
		t.Fatalf("B delete A's company = %d, want 404", code)
	}
	// A's company survives B's attempts and A can still read it.
	if code, _ := g.doAs(t, aTok, "GET", aPath, ""); code != 200 {
		t.Fatalf("A GET own company = %d, want 200 (did B's delete go through?)", code)
	}

	// A user cannot link another user's company to a task.
	if code, _ := g.doAs(t, bTok, "POST", "/api/tasks",
		fmt.Sprintf(`{"description":"x","goal":"`+gateTestGoal+`","company_ids":[%d]}`, aCo)); code != 403 {
		t.Fatalf("B create task linking A's company = %d, want 403", code)
	}

	// Reattribution is global maintenance → admin only.
	if code, _ := g.doAs(t, aTok, "POST", "/api/companies/reattribute", ""); code != 403 {
		t.Fatalf("user reattribute = %d, want 403", code)
	}
}

// TestCompanyTransfer: an admin can hand a company (e.g. one backfilled to the
// ARTEX bootstrap on deploy) to a user; a non-admin cannot.
func TestCompanyTransfer(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	co := createCompanyAs(t, g, aTok, fmt.Sprintf("xfer-%d", time.Now().UnixNano()))
	path := "/api/companies/" + strconv.FormatInt(co, 10) + "/owner"

	// A non-admin may not transfer, even its own company.
	if code, _ := g.doAs(t, aTok, "PUT", path, `{"owner":"`+bName+`"}`); code != 403 {
		t.Fatalf("user transfer = %d, want 403", code)
	}
	// Admin transfers A's company to B.
	if code, body := g.do(t, "PUT", path, `{"owner":"`+bName+`"}`); code != 200 {
		t.Fatalf("admin transfer = %d %v", code, body)
	}
	// Now B reaches it and A no longer does.
	if code, _ := g.doAs(t, bTok, "GET", "/api/companies/"+strconv.FormatInt(co, 10), ""); code != 200 {
		t.Fatalf("B GET transferred company = %d, want 200", code)
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/companies/"+strconv.FormatInt(co, 10), ""); code != 404 {
		t.Fatalf("A GET company after transfer = %d, want 404", code)
	}
}
