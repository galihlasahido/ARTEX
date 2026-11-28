package server

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestOperatorDataAccess: a 'user' sees only its own tasks' LLM records and tool
// executions; another user is refused the data and the single-record / delete /
// by-model routes; an admin sees everything.
func TestOperatorDataAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	// A owns a task.
	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"A","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	tid, _ := body["id"].(string)
	if tid == "" {
		t.Fatalf("no task id: %v", body)
	}
	g.cleanupTask(t, tid)
	task, ok := g.m.Task(tid)
	if !ok {
		t.Fatal("task missing after creation")
	}
	expID := task.ExpID

	// One LLM record and one tool execution belonging to A's task.
	if err := g.m.pg.InsertLLMRecord(&db.LLMRecord{Model: "m", SessionID: "s-" + tid, TaskID: tid, Worker: "planner", Status: "ok"}); err != nil {
		t.Fatalf("insert llm record: %v", err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.DeleteLLMRecords(tid) })
	if _, err := g.m.pg.Exploration(expID).AppendActivity(db.Activity{Worker: "worker", Kind: "tool_use", Tool: "bash", ToolUseID: "tu-" + tid, Summary: "id"}); err != nil {
		t.Fatalf("append tool_use activity: %v", err)
	}

	// --- LLM records list ---
	recID := func(tok string) int64 {
		t.Helper()
		code, body := g.doAs(t, tok, "GET", "/api/llm/records?task="+tid, "")
		if code != 200 {
			t.Fatalf("GET /api/llm/records = %d %v", code, body)
		}
		for _, it := range asList(body["records"]) {
			m, _ := it.(map[string]any)
			if fmt.Sprint(m["task_id"]) == tid {
				id, _ := m["id"].(float64)
				return int64(id)
			}
		}
		return 0
	}
	id := recID(aTok)
	if id == 0 {
		t.Fatal("A cannot see its own task's LLM record")
	}
	if recID(bTok) != 0 {
		t.Fatal("B sees A's task's LLM record")
	}
	if recID(g.token) == 0 {
		t.Fatal("admin cannot see the LLM record")
	}

	// --- Single record ---
	if code, _ := g.doAs(t, bTok, "GET", "/api/llm/records/"+strconv.FormatInt(id, 10), ""); code != 403 {
		t.Fatalf("B GET LLM record %d = %d, want 403", id, code)
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/llm/records/"+strconv.FormatInt(id, 10), ""); code != 200 {
		t.Fatalf("A GET own LLM record = %d, want 200", code)
	}

	// --- Task picker, by-model, delete: single-task routes gated ---
	code, tb := g.doAs(t, bTok, "GET", "/api/llm/records/tasks", "")
	if code != 200 {
		t.Fatalf("B GET records/tasks = %d", code)
	}
	for _, it := range asList(tb["tasks"]) {
		if m, _ := it.(map[string]any); fmt.Sprint(m["task_id"]) == tid {
			t.Fatal("B's task picker lists A's task")
		}
	}
	if code, _ := g.doAs(t, bTok, "GET", "/api/llm/records/by-model?task="+tid, ""); code != 403 {
		t.Fatalf("B by-model for A's task = %d, want 403", code)
	}
	if code, _ := g.doAs(t, bTok, "DELETE", "/api/llm/records?task="+tid, ""); code != 403 {
		t.Fatalf("B delete A's task records = %d, want 403", code)
	}
	// The record survives B's refused delete.
	if recID(aTok) == 0 {
		t.Fatal("A's LLM record vanished after B's refused delete")
	}

	// --- Tool executions (keyed by exploration id) ---
	hasExp := func(tok string) bool {
		t.Helper()
		code, body := g.doAs(t, tok, "GET", "/api/commands", "")
		if code != 200 {
			t.Fatalf("GET /api/commands = %d %v", code, body)
		}
		for _, it := range asList(body["commands"]) {
			if m, _ := it.(map[string]any); int64(m["exploration_id"].(float64)) == expID {
				return true
			}
		}
		return false
	}
	if !hasExp(aTok) {
		t.Fatal("A cannot see its own task's tool execution")
	}
	if hasExp(bTok) {
		t.Fatal("B sees A's task's tool execution")
	}
	if !hasExp(g.token) {
		t.Fatal("admin cannot see the tool execution")
	}
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}
