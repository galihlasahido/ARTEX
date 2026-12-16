package server

import (
	"strconv"
	"testing"
)

// TestConversationAccess: a 'user' sees and reaches only its own chats; another
// user's conversation is a 404 on every {id} route (they all pass through
// convByID); an admin reaches all.
func TestConversationAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	conv, err := g.m.pg.CreateConversationOwned("mainagent", "A chat", nil, false, false, aName)
	if err != nil {
		t.Fatalf("create conversation: %v", err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })
	id := strconv.FormatInt(conv.ID, 10)

	// Listing is scoped.
	listHas := func(tok string) bool {
		_, body := g.doAs(t, tok, "GET", "/api/conversations", "")
		items, _ := body["conversations"].([]any)
		for _, it := range items {
			if m, _ := it.(map[string]any); m != nil {
				if f, ok := m["id"].(float64); ok && int64(f) == conv.ID {
					return true
				}
			}
		}
		return false
	}
	if !listHas(aTok) {
		t.Fatal("A does not see its own conversation")
	}
	if listHas(bTok) {
		t.Fatal("B sees A's conversation in its list")
	}

	// Every {id} route is gated through convByID: B gets 404, A gets through.
	if code, _ := g.doAs(t, bTok, "GET", "/api/conversations/"+id+"/messages", ""); code != 404 {
		t.Fatalf("B read A's conversation messages = %d, want 404", code)
	}
	if code, _ := g.doAs(t, bTok, "PATCH", "/api/conversations/"+id, `{"title":"hijacked"}`); code != 404 {
		t.Fatalf("B rename A's conversation = %d, want 404", code)
	}
	if code, _ := g.doAs(t, bTok, "DELETE", "/api/conversations/"+id, ""); code != 404 {
		t.Fatalf("B delete A's conversation = %d, want 404", code)
	}
	// A's conversation survives and A can read it; admin can too.
	if c, _ := g.m.pg.GetConversation(conv.ID); c == nil {
		t.Fatal("A's conversation was deleted by B")
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/conversations/"+id+"/messages", ""); code != 200 {
		t.Fatalf("A read own conversation = %d, want 200", code)
	}
	if code, _ := g.do(t, "GET", "/api/conversations/"+id+"/messages", ""); code != 200 {
		t.Fatalf("admin read conversation = %d, want 200", code)
	}
}
