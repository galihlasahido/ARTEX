package server

import (
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// TestTrafficAccess: a 'user' sees traffic only for its own companies' hosts and
// cannot read another company's exchange by id; the destructive / outbound /
// global traffic routes are admin-only.
func TestTrafficAccess(t *testing.T) {
	g := newGateServer(t)
	tr, err := traffic.Open(filepath.Join(g.m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	g.m.traffic = tr

	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)
	stamp := time.Now().UnixNano()

	// A owns a company whose asset host matches the captured exchange.
	aCo := createCompanyAs(t, g, aTok, fmt.Sprintf("traffic-a-%d", stamp))
	host := fmt.Sprintf("api-%d.example.com", stamp)
	if _, err := g.m.pg.Exec(
		`INSERT INTO assets(type, company_id, domain, root_domain) VALUES('root_domain', $1, $2, $2)`,
		aCo, host); err != nil {
		t.Fatalf("insert asset host: %v", err)
	}

	// Ingest one exchange on that host (admin only).
	ingest := fmt.Sprintf(`{"exchanges":[{"method":"GET","url":"https://%s/v1/x","status":200,"responseBody":"ok"}]}`, host)
	if code, body := g.do(t, "POST", "/api/traffic/ingest", ingest); code != 200 {
		t.Fatalf("admin ingest = %d %v", code, body)
	}

	// Admin lists it and we capture its id.
	adminEx := getObj(t, g, g.token, "/api/traffic")["exchanges"].([]any)
	if len(adminEx) == 0 {
		t.Fatal("admin sees no exchanges after ingest")
	}
	exID, _ := adminEx[0].(map[string]any)["id"].(string)
	if exID == "" {
		t.Fatalf("no exchange id in %v", adminEx[0])
	}

	// A (owns the host's company) sees it; B (no companies) does not.
	if ex := getObj(t, g, aTok, "/api/traffic")["exchanges"].([]any); len(ex) == 0 {
		t.Fatal("A cannot see traffic for its own company's host")
	}
	if ex := getObj(t, g, bTok, "/api/traffic")["exchanges"].([]any); len(ex) != 0 {
		t.Fatalf("B sees A's company traffic: %v", ex)
	}

	// By-id read is host-scoped: B is refused, A is allowed.
	if code, _ := g.doAs(t, bTok, "GET", "/api/traffic/exchange?id="+exID, ""); code != 404 {
		t.Fatalf("B read A's exchange = %d, want 404", code)
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/traffic/exchange?id="+exID, ""); code != 200 {
		t.Fatalf("A read own exchange = %d, want 200", code)
	}

	// HAR export is host-scoped: A's export carries the entry, B's is empty.
	harEntries := func(tok string) int {
		doc := getObj(t, g, tok, "/api/traffic/export/har")
		logObj, _ := doc["log"].(map[string]any)
		if logObj == nil {
			return 0
		}
		return len(asList(logObj["entries"]))
	}
	if n := harEntries(aTok); n == 0 {
		t.Fatal("A HAR export has no entries for its own company's host")
	}
	if n := harEntries(bTok); n != 0 {
		t.Fatalf("B HAR export leaks A's traffic: %d entries", n)
	}

	// Host list is scoped the same way: A sees its host, B sees none.
	hostList := func(tok string) []any { return asList(getObj(t, g, tok, "/api/traffic/hosts")["hosts"]) }
	if len(hostList(aTok)) == 0 {
		t.Fatal("A host list omits its own company's host")
	}
	if n := len(hostList(bTok)); n != 0 {
		t.Fatalf("B host list leaks A's hosts: %d", n)
	}

	// Explicit company= scope goes through canAccessCompany: A may scope to its
	// own company and see the traffic; B scoping to A's company matches nothing.
	coPath := "/api/traffic?company=" + strconv.FormatInt(aCo, 10)
	if ex := asList(getObj(t, g, aTok, coPath)["exchanges"]); len(ex) == 0 {
		t.Fatal("A cannot see its own company-scoped traffic")
	}
	if ex := asList(getObj(t, g, bTok, coPath)["exchanges"]); len(ex) != 0 {
		t.Fatalf("B sees A's company-scoped traffic via company=: %v", ex)
	}

	// Destructive / outbound / global routes are admin-only.
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/traffic/replay", `{"method":"GET","url":"https://x/"}`},
		{"POST", "/api/traffic/ingest", `{"exchanges":[]}`},
		{"POST", "/api/traffic/import/har", `{}`},
		{"DELETE", "/api/traffic/all", ""},
		{"DELETE", "/api/traffic", ""},
		{"POST", "/api/traffic/rewrite-rules", `{}`},
		{"POST", "/api/traffic/hooks", `{}`},
	} {
		if code, _ := g.doAs(t, bTok, c.method, c.path, c.body); code != 403 {
			t.Fatalf("user %s %s = %d, want 403 (admin only)", c.method, c.path, code)
		}
	}
}
