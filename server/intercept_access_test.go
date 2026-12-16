package server

import (
	"fmt"
	"strconv"
	"testing"
)

// listHasID reports whether a JSON list under body[key] contains a row with the
// given numeric id (JSON numbers decode to float64).
func listHasID(items []any, id int64) bool {
	for _, it := range items {
		m, _ := it.(map[string]any)
		if n, ok := m["id"].(float64); ok && int64(n) == id {
			return true
		}
	}
	return false
}

func pendingIDs(t *testing.T, g *gateServer, token string) []any {
	t.Helper()
	code, body := g.doAs(t, token, "GET", "/api/intercept/pending", "")
	if code != 200 {
		t.Fatalf("GET /api/intercept/pending = %d %v", code, body)
	}
	items, _ := body["pending"].([]any)
	return items
}

// TestApprovalAccess: over the real mux, a 'user' sees and decides only the
// pending approvals of tasks it owns (plus unowned chat approvals); another user
// is refused; an admin sees all; always-allow is admin-only; and a denied
// decision leaves the row untouched.
func TestApprovalAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	_, cName := createTestUser(t, g, roleUser) // C owns no tasks
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)
	cTok := userToken(t, g, cName, roleUser, 1)

	// A creates a task and it gets a pending approval.
	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"A task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	tid, _ := body["id"].(string)
	if tid == "" {
		t.Fatalf("no task id: %v", body)
	}
	g.cleanupTask(t, tid)

	taskPID, err := g.m.pg.CreateInterceptPending(0, 0, tid, "worker", "bash", []byte(`{"command":"id"}`), "needs review")
	if err != nil {
		t.Fatalf("create task pending: %v", err)
	}
	// A chat approval belongs to a conversation A owns; it is private to A.
	conv, err := g.m.pg.CreateConversationOwned("mainagent", "chat", nil, false, false, aName)
	if err != nil {
		t.Fatalf("create conversation: %v", err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })
	chatPID, err := g.m.pg.CreateInterceptPending(0, conv.ID, "", "mainagent", "bash", []byte(`{"command":"ls"}`), "needs review")
	if err != nil {
		t.Fatalf("create chat pending: %v", err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, chatPID) })

	// Pending list: A sees its task approval and its own chat approval; B and the
	// task/chat-less C see neither; admin sees both.
	if ids := pendingIDs(t, g, aTok); !listHasID(ids, taskPID) || !listHasID(ids, chatPID) {
		t.Fatalf("A pending list missing own task (%d) or chat (%d) approval", taskPID, chatPID)
	}
	if ids := pendingIDs(t, g, bTok); listHasID(ids, taskPID) || listHasID(ids, chatPID) {
		t.Fatalf("B pending list leaked A's task or chat approval")
	}
	if ids := pendingIDs(t, g, cTok); listHasID(ids, taskPID) || listHasID(ids, chatPID) {
		t.Fatalf("C (no tasks/chats) pending list leaked A's task or chat approval")
	}
	if ids := pendingIDs(t, g, g.token); !listHasID(ids, taskPID) || !listHasID(ids, chatPID) {
		t.Fatalf("admin pending list missing task or chat approval")
	}

	// Get one: B is refused both A's task approval and A's chat approval.
	if code, _ := g.doAs(t, bTok, "GET", "/api/intercept/pending/"+strconv.FormatInt(taskPID, 10), ""); code != 403 {
		t.Fatalf("B GET A's task approval = %d, want 403", code)
	}
	if code, _ := g.doAs(t, bTok, "GET", "/api/intercept/pending/"+strconv.FormatInt(chatPID, 10), ""); code != 403 {
		t.Fatalf("B GET A's chat approval = %d, want 403", code)
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/intercept/pending/"+strconv.FormatInt(taskPID, 10), ""); code != 200 {
		t.Fatalf("A GET own task approval = %d, want 200", code)
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/intercept/pending/"+strconv.FormatInt(chatPID, 10), ""); code != 200 {
		t.Fatalf("A GET own chat approval = %d, want 200", code)
	}

	// Decide: B cannot decide A's task approval and the row stays pending.
	if code, _ := g.doAs(t, bTok, "POST", "/api/intercept/pending/"+strconv.FormatInt(taskPID, 10)+"/decide", `{"decision":"denied"}`); code != 403 {
		t.Fatalf("B decide A's task approval = %d, want 403", code)
	}
	if p, err := g.m.pg.GetInterceptPending(taskPID); err != nil || p == nil || p.Status != "pending" {
		t.Fatalf("task approval no longer pending after B's refused decide: %+v (err %v)", p, err)
	}

	// Batch decide: B's attempt on A's id is rejected per-id; admin's succeeds.
	_, bb := g.doAs(t, bTok, "POST", "/api/intercept/pending/batch-decide", fmt.Sprintf(`{"ids":[%d],"decision":"denied"}`, taskPID))
	if d, _ := bb["decided"].(float64); d != 0 {
		t.Fatalf("B batch-decided A's approval: %v", bb)
	}

	// Per-task approval list is gated like the task itself.
	if code, _ := g.doAs(t, bTok, "GET", "/api/intercept/task/"+tid, ""); code != 403 {
		t.Fatalf("B GET /api/intercept/task/%s = %d, want 403", tid, code)
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/intercept/task/"+tid, ""); code != 200 {
		t.Fatalf("A GET /api/intercept/task/%s = %d, want 200", tid, code)
	}

	// History never surfaces another user's task approval to B.
	code, hist := g.doAs(t, bTok, "GET", "/api/intercept/history", "")
	if code != 200 {
		t.Fatalf("B GET history = %d %v", code, hist)
	}
	if items, _ := hist["items"].([]any); listHasID(items, taskPID) {
		t.Fatalf("B history leaked A's task approval")
	}

	// always-allow mutates global Interception Rules state → admin only.
	if code, _ := g.doAs(t, aTok, "POST", "/api/intercept/pending/"+strconv.FormatInt(taskPID, 10)+"/always-allow", ""); code != 403 {
		t.Fatalf("user always-allow = %d, want 403 (admin only)", code)
	}
}
