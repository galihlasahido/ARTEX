package server

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"

	"github.com/Autumn-27/artex/sidequestion"
)

// TestExplorationTaskScopeAccess: the /api/exploration/*?task= cluster (gated by
// scopedTask) must not leak one user's task telemetry to another. A reaches its
// own task's views; B is denied (404 on the fail-closed routes, empty on the
// 200-shape routes); and ?task= with no value never falls back to a global or
// active-task view.
func TestExplorationTaskScopeAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"A task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	tid, _ := body["id"].(string)
	if tid == "" {
		t.Fatalf("no task id: %v", body)
	}
	t.Cleanup(func() { g.cleanupTask(t, tid) })

	// activityHistory 404s on a denied/absent task (fail closed).
	if c, _ := g.doAs(t, aTok, "GET", "/api/exploration/activity/history?task="+tid, ""); c != 200 {
		t.Fatalf("A GET own activity/history = %d, want 200", c)
	}
	if c, _ := g.doAs(t, bTok, "GET", "/api/exploration/activity/history?task="+tid, ""); c != 404 {
		t.Fatalf("B GET A's activity/history = %d, want 404 (denied task must not resolve)", c)
	}
	// No task value must not leak an active/global task.
	if c, _ := g.doAs(t, bTok, "GET", "/api/exploration/activity/history", ""); c != 404 {
		t.Fatalf("B GET activity/history with no task = %d, want 404", c)
	}

	// graph returns a 200 shape; a denied caller must get the empty shape, never
	// another task's nodes.
	c, gb := g.doAs(t, bTok, "GET", "/api/exploration/graph?task="+tid, "")
	if c != 200 {
		t.Fatalf("B GET A's graph = %d, want 200 (empty)", c)
	}
	if nodes, _ := gb["nodes"].([]any); len(nodes) != 0 {
		t.Fatalf("B saw %d nodes of A's graph; want 0 (empty fail-closed shape)", len(nodes))
	}

	// chat is a mutation: a denied caller hits the "no active task" gate, not A's task.
	if c, _ := g.doAs(t, bTok, "POST", "/api/chat?task="+tid, `{"message":"status?"}`); c != 404 {
		t.Fatalf("B POST chat at A's task = %d, want 404", c)
	}

	// Admin reaches the task's views.
	if c, _ := g.do(t, "GET", "/api/exploration/activity/history?task="+tid, ""); c != 200 {
		t.Fatalf("admin GET activity/history = %d, want 200", c)
	}
}

// TestTaskArchiveOwnerAccess: task-archive routes are keyed on archive id (not
// task id), so taskAccessOK does not cover them. archiveAccessOK / archiveRestrict
// must scope them to the archive's task owner — resolved from the DB, since an
// archived task is not in the live manager (the TaskOwnerGroup fallback).
func TestTaskArchiveOwnerAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	// A task owned by A that lives only in the DB (never loaded into the live
	// manager map) — exactly the archived-task shape the gate's fallback handles.
	ptask, err := g.m.PG().CreateTaskWithOptions("A archived", "goal", db.TaskCreateOptions{Owner: aName})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.PG().DeleteTask(ptask.ID) }) // cascades the archive row

	// Make it archivable (paused satisfies the archive eligibility check).
	if _, err := g.m.PG().Exec("UPDATE tasks SET paused=true WHERE id=$1", ptask.ID); err != nil {
		t.Fatal(err)
	}
	arch, err := g.m.PG().QueueTaskArchive(ptask.ID)
	if err != nil {
		t.Fatal(err)
	}
	aid := strconv.FormatInt(arch.ID, 10)

	// get by id: owner yes, non-owner 403 (gate), admin yes.
	if c, _ := g.doAs(t, aTok, "GET", "/api/task-archives/"+aid, ""); c != 200 {
		t.Fatalf("A GET own archive = %d, want 200", c)
	}
	if c, _ := g.doAs(t, bTok, "GET", "/api/task-archives/"+aid, ""); c != 403 {
		t.Fatalf("B GET A's archive = %d, want 403", c)
	}
	if c, _ := g.do(t, "GET", "/api/task-archives/"+aid, ""); c != 200 {
		t.Fatalf("admin GET archive = %d, want 200", c)
	}

	// list: A's archive appears for A and admin, never for B.
	if !archiveListHas(t, g, aTok, arch.ID) {
		t.Fatal("A's archive missing from A's archive list")
	}
	if archiveListHas(t, g, bTok, arch.ID) {
		t.Fatal("A's archive leaked into B's archive list")
	}

	// batch delete: B's attempt reports no-access and leaves the row intact.
	c, bb := g.doAs(t, bTok, "POST", "/api/task-archives/delete/batch", fmt.Sprintf(`{"archive_ids":[%d]}`, arch.ID))
	if c != 202 {
		t.Fatalf("B batch delete = %d, want 202", c)
	}
	if items, _ := bb["items"].([]any); len(items) == 1 {
		if m, _ := items[0].(map[string]any); m != nil {
			if m["error"] != "no access" {
				t.Fatalf("B batch delete item error = %v, want \"no access\"", m["error"])
			}
		}
	}
	if got, err := g.m.PG().GetTaskArchive(arch.ID); err != nil || got == nil {
		t.Fatalf("A's archive row was removed by B's batch delete (err=%v)", err)
	}
}

func archiveListHas(t *testing.T, g *gateServer, tok string, id int64) bool {
	t.Helper()
	_, body := g.doAs(t, tok, "GET", "/api/task-archives", "")
	items, _ := body["items"].([]any)
	for _, it := range items {
		m, _ := it.(map[string]any)
		if m == nil {
			continue
		}
		if n, ok := m["id"].(float64); ok && int64(n) == id {
			return true
		}
	}
	return false
}

// TestInterceptPendingSummaryAccess: the per-task pending-summary telemetry must
// be gated to the task's owner.
func TestInterceptPendingSummaryAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"A task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	tid, _ := body["id"].(string)
	t.Cleanup(func() { g.cleanupTask(t, tid) })

	if c, _ := g.doAs(t, aTok, "GET", "/api/intercept/task/"+tid+"/pending-summary", ""); c != 200 {
		t.Fatalf("A GET own pending-summary = %d, want 200", c)
	}
	if c, _ := g.doAs(t, bTok, "GET", "/api/intercept/task/"+tid+"/pending-summary", ""); c != 403 {
		t.Fatalf("B GET A's pending-summary = %d, want 403", c)
	}
}

// TestChatUploadTaskAccess: uploading into a task's work dir must be gated to the
// owner. B is refused at the deniesTask gate (before any multipart parsing); A
// passes the gate (and only then fails on the empty body).
func TestChatUploadTaskAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"A task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	tid, _ := body["id"].(string)
	t.Cleanup(func() { g.cleanupTask(t, tid) })

	if c, _ := g.doAs(t, bTok, "POST", "/api/chat/upload?scope=task&id="+tid, ""); c != 403 {
		t.Fatalf("B upload into A's task = %d, want 403", c)
	}
	// A clears the gate; the empty body then fails downstream (not a 403).
	if c, _ := g.doAs(t, aTok, "POST", "/api/chat/upload?scope=task&id="+tid, ""); c == 403 {
		t.Fatalf("A upload into own task = 403, want the gate to pass")
	}
}

// TestSideQuestionOwnerAccess: a side-question request is reachable only through
// its owning conversation/task. B must not cancel A's request; the denial is a
// 404 (not a 403) so existence does not leak.
func TestSideQuestionOwnerAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	conv, err := g.m.pg.CreateConversationOwned("mainagent", "A chat", nil, false, false, aName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })

	snap := sidequestion.Snapshot{
		Parent:     sidequestion.Parent{ConversationID: conv.ID},
		RunID:      1,
		Version:    1,
		CapturedAt: time.Now().UTC(),
		Model:      sidequestion.Model{Model: "fixture"},
		Request:    llm.CompletionRequest{Messages: []llm.Message{llm.UserText("q")}},
	}
	ctx := t.Context()
	if err := g.m.pg.SaveSideSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	ex, _, err := g.m.pg.StartSideRequest(ctx, snap, "client-1", "question?")
	if err != nil || ex == nil {
		t.Fatalf("StartSideRequest: %v", err)
	}

	if c, _ := g.doAs(t, bTok, "POST", "/api/side-questions/"+ex.ID+"/cancel", ""); c != 404 {
		t.Fatalf("B cancel A's side-question = %d, want 404 (no existence leak)", c)
	}
	if c, _ := g.doAs(t, aTok, "POST", "/api/side-questions/"+ex.ID+"/cancel", ""); c != 200 {
		t.Fatalf("A cancel own side-question = %d, want 200", c)
	}
}

// TestTokenAggregatesAdminOnly: the fleet-wide token dashboards expose no
// per-user data to a 'user'; a restricted caller gets the empty shape.
func TestTokenAggregatesAdminOnly(t *testing.T) {
	g := newGateServer(t)
	_, uName := createTestUser(t, g, roleUser)
	uTok := userToken(t, g, uName, roleUser, 1)

	// The array routes return a bare JSON array; assert the restricted path is
	// reachable and returns its empty shape (200).
	if c, _ := g.doAs(t, uTok, "GET", "/api/tokens/conversations", ""); c != 200 {
		t.Fatalf("user GET tokens/conversations = %d, want 200", c)
	}
	if c, _ := g.doAs(t, uTok, "GET", "/api/tokens/daily", ""); c != 200 {
		t.Fatalf("user GET tokens/daily = %d, want 200", c)
	}
	c, ub := g.doAs(t, uTok, "GET", "/api/tokens/usage", "")
	if c != 200 {
		t.Fatalf("user GET tokens/usage = %d, want 200", c)
	}
	if bp, _ := ub["by_profile"].([]any); len(bp) != 0 {
		t.Fatalf("user saw %d by_profile rows; want 0 (fleet aggregate is admin-only)", len(bp))
	}
	if dl, _ := ub["daily"].([]any); len(dl) != 0 {
		t.Fatalf("user saw %d daily rows; want 0", len(dl))
	}
	// Admin reaches the dashboards.
	if c, _ := g.do(t, "GET", "/api/tokens/usage", ""); c != 200 {
		t.Fatalf("admin GET tokens/usage = %d, want 200", c)
	}
}
