package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTaskPathNumericID(t *testing.T) {
	type want struct {
		id int64
		ok bool
	}
	cases := map[string]want{
		"/api/tasks/8":                {8, true},
		"/api/tasks/8/control":        {8, true},
		"/api/tasks/123/findings":     {123, true},
		"/api/tasks/+8/lessons":       {8, true}, // parsed as the handler does, so the gate cannot be bypassed
		"/api/tasks/08/scope":         {8, true}, // leading zero still resolves task 8
		"/api/tasks":                  {0, false},
		"/api/tasks/":                 {0, false},
		"/api/tasks/control/batch":    {0, false},
		"/api/tasks/category/batch":   {0, false},
		"/api/tasks/archive/batch":    {0, false},
		"/api/settings":               {0, false},
		"/api/tasks/8x/control":       {0, false}, // non-numeric segment is not an id
		"/api/intercept/task/scope-1": {0, false},
	}
	for path, w := range cases {
		id, ok := taskPathNumericID(path)
		if id != w.id || ok != w.ok {
			t.Errorf("taskPathNumericID(%q) = (%d, %v), want (%d, %v)", path, id, ok, w.id, w.ok)
		}
	}
}

func TestCanAccessTaskOwner(t *testing.T) {
	s := &Server{} // group branch is not exercised (GroupID nil), so no Manager needed
	task := &Task{Owner: "alice", GroupID: nil}

	admin := principal{username: "ARTEX", role: roleAdmin}
	alice := principal{username: "alice", role: roleUser}
	bob := principal{username: "bob", role: roleUser}

	if !s.canAccessTask(admin, task) {
		t.Fatal("admin denied access")
	}
	if !s.canAccessTask(alice, task) {
		t.Fatal("owner denied access")
	}
	if s.canAccessTask(bob, task) {
		t.Fatal("non-owner granted access to an ungrouped task")
	}
	if s.canAccessTask(alice, &Task{Owner: "", GroupID: nil}) {
		t.Fatal("empty-owner task granted to a non-admin")
	}
}

// TestTaskOwnershipAccess: over the real mux, a 'user' sees and reaches only the
// tasks it created; another user is refused; an admin sees all.
func TestTaskOwnershipAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	// A creates a task.
	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"A task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	tid, _ := body["id"].(string)
	if tid == "" {
		t.Fatalf("no task id: %v", body)
	}
	t.Cleanup(func() { g.cleanupTask(t, tid) })

	// A reaches its own task and sees it in the list.
	if code, _ := g.doAs(t, aTok, "GET", "/api/tasks/"+tid, ""); code != 200 {
		t.Fatalf("A GET own task = %d, want 200", code)
	}
	if !listHasTask(t, g, aTok, tid) {
		t.Fatal("A's own task missing from A's task list")
	}

	// B cannot reach it and does not see it.
	if code, _ := g.doAs(t, bTok, "GET", "/api/tasks/"+tid, ""); code != 403 {
		t.Fatalf("B GET A's task = %d, want 403", code)
	}
	if listHasTask(t, g, bTok, tid) {
		t.Fatal("A's task leaked into B's task list")
	}

	// Admin sees everything.
	if code, _ := g.do(t, "GET", "/api/tasks/"+tid, ""); code != 200 {
		t.Fatalf("admin GET task = %d, want 200", code)
	}
}

// TestTaskOwnerPersistsAndReloads checks that the owner column round-trips: a
// task created with an owner loads from the DB (as a fresh Manager would at
// startup, via taskFromPG) with that owner intact, so access survives a restart.
func TestTaskOwnerPersistsAndReloads(t *testing.T) {
	g := newGateServer(t)
	pt, err := g.m.PG().CreateTaskWithOptions("reload owner", "goal", db.TaskCreateOptions{Owner: "carol"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.PG().DeleteTask(pt.ID) })
	if pt.Owner != "carol" {
		t.Fatalf("db create owner = %q, want carol", pt.Owner)
	}
	// A fresh Manager over the same DB is the real boot path: it loads the task
	// row (taskFromPG) and must carry the owner onto the runtime Task it serves.
	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m2.Close() })
	m2.LoadExisting() // the boot step that hydrates the task map from the DB
	rt, ok := m2.Task(strconv.FormatInt(pt.ID, 10))
	if !ok {
		t.Fatal("fresh Manager did not load the task from the DB")
	}
	if rt.Owner != "carol" {
		t.Fatalf("reloaded task owner = %q, want carol (owner did not persist across a restart)", rt.Owner)
	}
	carol := principal{username: "carol", role: roleUser}
	dave := principal{username: "dave", role: roleUser}
	if !g.s.canAccessTask(carol, rt) {
		t.Fatal("owner denied access to reloaded task")
	}
	if g.s.canAccessTask(dave, rt) {
		t.Fatal("non-owner granted access to reloaded task")
	}
}

// TestTaskGroupSharing: a task placed in a shared group becomes reachable by the
// group's other members, exercising the group branch of canAccessTask.
func TestTaskGroupSharing(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	grp, err := g.m.PG().CreateTaskGroup(fmt.Sprintf("shared-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.PG().DeleteTaskGroup(grp.ID) })
	if err := g.m.PG().SetTaskGroupMembers(grp.ID, []string{aName, bName}); err != nil {
		t.Fatal(err)
	}

	// A creates a task; B is not an owner, so B is refused until it is grouped.
	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"shared task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	tid, _ := body["id"].(string)
	t.Cleanup(func() { g.cleanupTask(t, tid) })
	if c, _ := g.doAs(t, bTok, "GET", "/api/tasks/"+tid, ""); c != 403 {
		t.Fatalf("B GET ungrouped task = %d, want 403", c)
	}

	// A (a member) places the task in the shared group.
	if c, b := g.doAs(t, aTok, "PUT", "/api/tasks/"+tid+"/group", fmt.Sprintf(`{"group_id":%d}`, grp.ID)); c != 200 {
		t.Fatalf("A set task group = %d %v", c, b)
	}

	// B now reaches it and sees it in B's list.
	if c, _ := g.doAs(t, bTok, "GET", "/api/tasks/"+tid, ""); c != 200 {
		t.Fatalf("B GET grouped task = %d, want 200", c)
	}
	if !listHasTask(t, g, bTok, tid) {
		t.Fatal("shared task missing from B's task list")
	}
}

// TestTaskGateEnforcement exercises the per-task gates that are not plain
// /api/tasks/{id} GETs: the batch handlers, source-task inheritance, numeric
// company scope-add, set-active, and the non-canonical-id fail-open.
func TestTaskGateEnforcement(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	// A owns a task; B owns a task and a company.
	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"A task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	aTID, _ := body["id"].(string)
	t.Cleanup(func() { g.cleanupTask(t, aTID) })

	code, body = g.doAs(t, bTok, "POST", "/api/tasks", `{"description":"B task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("B create task = %d %v", code, body)
	}
	bTID, _ := body["id"].(string)
	t.Cleanup(func() { g.cleanupTask(t, bTID) })

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	aCompany, err := g.m.PG().Companies().UpsertByName("a-co-"+suffix, aName)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("control batch refuses another owner's task", func(t *testing.T) {
		code, body := g.doAs(t, bTok, "POST", "/api/tasks/control/batch",
			fmt.Sprintf(`{"task_ids":["%s"],"action":"pause"}`, aTID))
		if code != 200 {
			t.Fatalf("batch control = %d %v", code, body)
		}
		items, _ := body["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("items = %v", body)
		}
		item, _ := items[0].(map[string]any)
		if item["error"] != "no access" {
			t.Fatalf("batch item = %v, want error \"no access\"", item)
		}
	})

	t.Run("source inheritance refuses an inaccessible task", func(t *testing.T) {
		code, _ := g.doAs(t, bTok, "POST", "/api/tasks",
			fmt.Sprintf(`{"description":"inherit","goal":"%s","source_task_ids":["%s"]}`, gateTestGoal, aTID))
		if code != 403 {
			t.Fatalf("B inherit A's task = %d, want 403", code)
		}
	})

	t.Run("numeric company scope-add refuses another owner's company", func(t *testing.T) {
		code, _ := g.doAs(t, bTok, "POST", "/api/tasks/"+bTID+"/scope",
			fmt.Sprintf(`{"kind":"company","value":"%d","reason":"x"}`, aCompany))
		if code != 404 {
			t.Fatalf("B add A's company to own task = %d, want 404", code)
		}
	})

	t.Run("set-active refuses another owner's task", func(t *testing.T) {
		code, _ := g.doAs(t, bTok, "POST", "/api/active", fmt.Sprintf(`{"id":"%s"}`, aTID))
		if code != 403 {
			t.Fatalf("B set-active A's task = %d, want 403", code)
		}
	})

	t.Run("non-canonical id cannot bypass the gate", func(t *testing.T) {
		// "+<id>" and a zero-padded id parse to the same task inside handlers, so
		// the gate must deny them for a non-owner just as it denies the plain id.
		for _, variant := range []string{"+" + aTID, "0" + aTID} {
			code, _ := g.doAs(t, bTok, "GET", "/api/tasks/"+variant+"/lessons", "")
			if code != 403 {
				t.Fatalf("B GET /api/tasks/%s/lessons = %d, want 403", variant, code)
			}
		}
	})
}

func TestFindingIDFromPath(t *testing.T) {
	type want struct {
		id int64
		ok bool
	}
	cases := map[string]want{
		"/api/exploration/findings/42":             {42, true},
		"/api/exploration/findings/42/lineage":     {42, true},
		"/api/exploration/findings/+42/retests":    {42, true}, // parsed as the handler does, so the gate cannot be bypassed
		"/api/exploration/findings/042":            {42, true}, // leading zero still resolves finding 42
		"/api/exploration/findings":                {0, false},
		"/api/exploration/findings/":               {0, false},
		"/api/exploration/findings/groups":         {0, false},
		"/api/exploration/findings/stats":          {0, false},
		"/api/exploration/findings/asset-tree":     {0, false},
		"/api/exploration/findings/export":         {0, false},
		"/api/exploration/findings/bulk-status":    {0, false},
		"/api/exploration/findings/retests/active": {0, false},
		"/api/tasks/8":                             {0, false},
	}
	for path, w := range cases {
		id, ok := findingIDFromPath(path)
		if id != w.id || ok != w.ok {
			t.Errorf("findingIDFromPath(%q) = (%d, %v), want (%d, %v)", path, id, ok, w.id, w.ok)
		}
	}
}

// TestFindingOwnershipAccess: a finding follows its task's owner. A 'user' may
// reach a finding only of a task it owns; another user is refused (403) and does
// not see it listed; an admin sees all. A non-canonical id cannot bypass the gate.
func TestFindingOwnershipAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	// A creates a task; it owns it.
	code, body := g.doAs(t, aTok, "POST", "/api/tasks", `{"description":"A task","goal":"`+gateTestGoal+`"}`)
	if code != 201 {
		t.Fatalf("A create task = %d %v", code, body)
	}
	tid, _ := body["id"].(string)
	t.Cleanup(func() { g.cleanupTask(t, tid) })
	tidNum, _ := strconv.ParseInt(tid, 10, 64)

	// Record a finding under A's task (the standalone finding id is the DTO id
	// used by the /api/exploration/findings/{id} routes).
	task, err := g.m.PG().GetTask(tidNum)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := g.s.evidenceStore().Record(t.Context(),
		db.RecordFindingInput{TaskID: tidNum, ExplorationID: task.ExplorationID, Summary: "a-private-finding", Severity: "low", Worker: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fid := strconv.FormatInt(rec.FindingID, 10)

	// A reaches its own finding and sees it in the list.
	if c, _ := g.doAs(t, aTok, "GET", "/api/exploration/findings/"+fid, ""); c != 200 {
		t.Fatalf("A GET own finding = %d, want 200", c)
	}
	if !listHasFinding(t, g, aTok, fid) {
		t.Fatal("A's own finding missing from A's findings list")
	}

	// B cannot reach it, does not see it, and cannot slip past with a non-canonical id.
	if c, _ := g.doAs(t, bTok, "GET", "/api/exploration/findings/"+fid, ""); c != 403 {
		t.Fatalf("B GET A's finding = %d, want 403", c)
	}
	for _, variant := range []string{"+" + fid, "0" + fid} {
		if c, _ := g.doAs(t, bTok, "GET", "/api/exploration/findings/"+variant+"/lineage", ""); c != 403 {
			t.Fatalf("B GET /api/exploration/findings/%s/lineage = %d, want 403", variant, c)
		}
	}
	if listHasFinding(t, g, bTok, fid) {
		t.Fatal("A's finding leaked into B's findings list")
	}

	// Admin sees everything.
	if c, _ := g.do(t, "GET", "/api/exploration/findings/"+fid, ""); c != 200 {
		t.Fatalf("admin GET finding = %d, want 200", c)
	}

	// B cannot mutate A's finding: the single-id routes are gated (403), and the
	// bulk routes narrow the id list to nothing (400 "no finding ids").
	t.Run("B cannot PATCH A's finding", func(t *testing.T) {
		if c, _ := g.doAs(t, bTok, "PATCH", "/api/exploration/findings/"+fid, `{"status":"ignored"}`); c != 403 {
			t.Fatalf("B PATCH = %d, want 403", c)
		}
	})
	t.Run("B cannot DELETE A's finding", func(t *testing.T) {
		if c, _ := g.doAs(t, bTok, "DELETE", "/api/exploration/findings/"+fid, ""); c != 403 {
			t.Fatalf("B DELETE = %d, want 403", c)
		}
	})
	t.Run("B bulk-status drops A's finding", func(t *testing.T) {
		if c, _ := g.doAs(t, bTok, "POST", "/api/exploration/findings/bulk-status",
			fmt.Sprintf(`{"ids":[%s],"status":"ignored"}`, fid)); c != 400 {
			t.Fatalf("B bulk-status = %d, want 400 (no accessible ids)", c)
		}
	})
	t.Run("B bulk-report-state drops A's finding", func(t *testing.T) {
		if c, _ := g.doAs(t, bTok, "POST", "/api/exploration/findings/bulk-report-state",
			fmt.Sprintf(`{"ids":[%s],"report_state":"submitted"}`, fid)); c != 400 {
			t.Fatalf("B bulk-report-state = %d, want 400 (no accessible ids)", c)
		}
	})
	t.Run("B stats exclude A's finding", func(t *testing.T) {
		c, body := g.doAs(t, bTok, "GET", "/api/exploration/findings/stats", "")
		if c != 200 {
			t.Fatalf("B stats = %d, want 200", c)
		}
		if total, _ := body["total"].(float64); total != 0 {
			t.Fatalf("B stats total = %v, want 0", body["total"])
		}
	})
	// A's finding is untouched by B's attempts.
	if c, _ := g.doAs(t, aTok, "GET", "/api/exploration/findings/"+fid, ""); c != 200 {
		t.Fatalf("A GET own finding after B's attempts = %d, want 200", c)
	}

	// Chat @-mentions follow the same finding access (ungrouped: B denied, A allowed).
	t.Run("chat mention gate follows finding access", func(t *testing.T) {
		reqB := httptest.NewRequest("POST", "/api/chat", nil).
			WithContext(withIdentity(context.Background(), principal{username: bName, role: roleUser}))
		if g.s.chatMentionAllowed(reqB, chatMentionRef{Kind: "finding", ID: rec.FindingID}) {
			t.Fatal("B allowed to @-mention A's finding")
		}
		reqA := httptest.NewRequest("POST", "/api/chat", nil).
			WithContext(withIdentity(context.Background(), principal{username: aName, role: roleUser}))
		if !g.s.chatMentionAllowed(reqA, chatMentionRef{Kind: "finding", ID: rec.FindingID}) {
			t.Fatal("A denied @-mentioning its own finding")
		}
	})

	// Once A places its task in a group B belongs to, B reaches the finding.
	t.Run("group member gains finding access", func(t *testing.T) {
		grp, err := g.m.PG().CreateTaskGroup(fmt.Sprintf("fgrp-%d", time.Now().UnixNano()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.m.PG().DeleteTaskGroup(grp.ID) })
		if err := g.m.PG().SetTaskGroupMembers(grp.ID, []string{aName, bName}); err != nil {
			t.Fatal(err)
		}
		if c, b := g.doAs(t, aTok, "PUT", "/api/tasks/"+tid+"/group", fmt.Sprintf(`{"group_id":%d}`, grp.ID)); c != 200 {
			t.Fatalf("A group task = %d %v", c, b)
		}
		if c, _ := g.doAs(t, bTok, "GET", "/api/exploration/findings/"+fid, ""); c != 200 {
			t.Fatalf("B GET grouped finding = %d, want 200", c)
		}
		if !listHasFinding(t, g, bTok, fid) {
			t.Fatal("shared finding missing from B's list")
		}
	})
}

func listHasFinding(t *testing.T, g *gateServer, token, id string) bool {
	t.Helper()
	code, body := g.doAs(t, token, "GET", "/api/exploration/findings?page=1&limit=100", "")
	if code != 200 {
		t.Fatalf("GET /api/exploration/findings = %d %v", code, body)
	}
	items, _ := body["items"].([]any)
	for _, it := range items {
		m, _ := it.(map[string]any)
		if fmt.Sprint(m["finding_id"]) == id {
			return true
		}
	}
	return false
}

func listHasTask(t *testing.T, g *gateServer, token, id string) bool {
	t.Helper()
	code, body := g.doAs(t, token, "GET", "/api/tasks", "")
	if code != 200 {
		t.Fatalf("GET /api/tasks = %d %v", code, body)
	}
	tasks, _ := body["tasks"].([]any)
	for _, it := range tasks {
		m, _ := it.(map[string]any)
		if fmt.Sprint(m["id"]) == id {
			return true
		}
	}
	return false
}
