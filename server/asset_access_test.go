package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// getObj sends an authenticated GET and decodes a JSON object response.
func getObj(t *testing.T, g *gateServer, token, path string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", path, strings.NewReader(""))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	g.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// TestAssetAccess: a 'user' sees and deletes only the assets of its own
// companies; another user's company assets are invisible and undeletable; an
// admin sees all.
func TestAssetAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)
	stamp := time.Now().UnixNano()

	aCo := createCompanyAs(t, g, aTok, fmt.Sprintf("asset-a-%d", stamp))
	domain := fmt.Sprintf("asset-%d.example", stamp)
	var assetID int64
	if err := g.m.pg.QueryRow(
		`INSERT INTO assets(type, company_id, domain, root_domain) VALUES('root_domain', $1, $2, $2) RETURNING id`,
		aCo, domain).Scan(&assetID); err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })

	aPath := "/api/assets?company_id=" + strconv.FormatInt(aCo, 10)
	// A sees its company's asset; B (not owning the company) gets an empty page.
	if n := getObj(t, g, aTok, aPath)["total"].(float64); n < 1 {
		t.Fatal("A cannot see its own company's asset")
	}
	if n := getObj(t, g, bTok, aPath)["total"].(float64); n != 0 {
		t.Fatalf("B sees A's company assets by company_id: total=%v", n)
	}

	// Unscoped default view: present for A, absent for B.
	hasDomain := func(tok string) bool {
		body := getObj(t, g, tok, "/api/assets?type=root_domain&limit=500")
		raw, _ := json.Marshal(body["assets"])
		return strings.Contains(string(raw), domain)
	}
	if !hasDomain(aTok) {
		t.Fatal("A's unscoped asset view omits its own asset")
	}
	if hasDomain(bTok) {
		t.Fatal("B's unscoped asset view leaks A's asset")
	}
	if !hasDomain(g.token) {
		t.Fatal("admin unscoped view omits the asset")
	}

	// Delete: B cannot delete A's asset; it survives; A can.
	if code, body := g.doAs(t, bTok, "DELETE", "/api/assets", fmt.Sprintf(`{"ids":[%d]}`, assetID)); code != 200 || body["deleted"].(float64) != 0 {
		t.Fatalf("B delete A's asset = %d deleted=%v, want 200 deleted=0", code, body["deleted"])
	}
	var exists bool
	_ = g.m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1)`, assetID).Scan(&exists)
	if !exists {
		t.Fatal("A's asset was deleted by B")
	}

	// /api/stats global counts are scoped: a restricted user never learns the
	// fleet traffic volume, and B (no companies) does not see A's asset in its
	// scoped asset counts.
	bStats := getObj(t, g, bTok, "/api/stats")
	if _, ok := bStats["traffic"]; ok {
		t.Fatal("restricted user stats leaks the global traffic count")
	}
	if n, _ := bStats["assets"].(float64); n != 0 {
		t.Fatalf("B scoped asset count = %v, want 0 (owns no companies)", n)
	}
}
