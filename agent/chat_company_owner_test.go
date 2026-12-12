package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestChatCompanyOwnerFromContext proves the per-user company attribution of the
// task-less (chat / orchestrator) ToolSet: companyOwner reads the owner from the
// run context (WithChatCompanyAccess), so a company created in a user's chat belongs to
// that user, not the ARTEX bootstrap, and list_companies in that chat shows only
// the user's own companies. This is the shared buildDomainReg ToolSet, so the
// owner can only travel in ctx — exactly the path a conversation run uses.
func TestChatCompanyOwnerFromContext(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "") // task-less: taskID==0, the chat / orchestrator case
	ts.SetAssetStore(d.Assets(), d.Companies())

	const (
		nameB     = "chatco-ownerb-test"
		nameA     = "chatco-ownera-test"
		nameArtex = "chatco-artex-test"
		ownerB    = "chat-owner-b-test"
		ownerA    = "chat-owner-a-test"
	)
	defer d.Exec(`DELETE FROM companies WHERE name IN ($1,$2,$3)`, nameB, nameA, nameArtex)

	// insert_company run inside B's chat: the owner is carried in ctx.
	ctxB := WithChatCompanyAccess(context.Background(), db.CompanyAccess{Owner: ownerB})
	in, _ := json.Marshal(map[string]any{"company": nameB, "scope": "b.example.com"})
	res, err := ts.addCompanyScope().Call(ctxB, in, nil)
	if err != nil || res.IsError {
		t.Fatalf("insert_company in B's chat: err=%v res=%v", err, res.Flatten())
	}

	// The company is B's, not the ARTEX bootstrap's (companies are namespaced per
	// owner, so attribution and lookup must agree).
	if c, _ := d.Companies().GetCompanyByName(nameB, ownerB); c == nil {
		t.Fatal("company created in B's chat is not owned by B")
	}
	if c, _ := d.Companies().GetCompanyByName(nameB, "ARTEX"); c != nil {
		t.Fatal("company created in B's chat leaked to the ARTEX bootstrap owner")
	}

	// Seed an ARTEX company and an A company directly.
	if _, _, err := d.Companies().UpsertCompany(nameArtex, "", "ARTEX"); err != nil {
		t.Fatalf("seed ARTEX company: %v", err)
	}
	if _, _, err := d.Companies().UpsertCompany(nameA, "", ownerA); err != nil {
		t.Fatalf("seed A company: %v", err)
	}

	// list_companies in B's chat shows B's company and excludes ARTEX's and A's —
	// the cross-user read that was global before per-user scoping.
	lres, err := ts.listCompanies().Call(ctxB, json.RawMessage(`{}`), nil)
	if err != nil || lres.IsError {
		t.Fatalf("list_companies in B's chat: err=%v res=%v", err, lres.Flatten())
	}
	var out struct {
		Companies []struct {
			Name string `json:"name"`
		} `json:"companies"`
	}
	if err := json.Unmarshal([]byte(lres.Flatten()), &out); err != nil {
		t.Fatalf("decode list_companies: %v (%s)", err, lres.Flatten())
	}
	seen := map[string]bool{}
	for _, c := range out.Companies {
		seen[c.Name] = true
	}
	if !seen[nameB] {
		t.Error("list_companies in B's chat did not show B's own company")
	}
	if seen[nameArtex] {
		t.Error("list_companies in B's chat leaked the ARTEX bootstrap's company")
	}
	if seen[nameA] {
		t.Error("list_companies in B's chat leaked user A's company")
	}
}
