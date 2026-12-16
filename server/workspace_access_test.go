package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// asList coerces a decoded JSON value to a slice, tolerating a nil/absent field.
func asList(v any) []any {
	out, _ := v.([]any)
	return out
}

// TestWorkspaceAccess: a 'user' browses only its own tasks' / explorations'
// workspace subtrees; another user's task files and the shared non-attributable
// areas are invisible; an admin reaches everything.
func TestWorkspaceAccess(t *testing.T) {
	g := newGateServer(t)
	_, aName := createTestUser(t, g, roleUser)
	_, bName := createTestUser(t, g, roleUser)
	aTok := userToken(t, g, aName, roleUser, 1)
	bTok := userToken(t, g, bName, roleUser, 1)

	mkTask := func(tok, desc string) (string, int64) {
		code, body := g.doAs(t, tok, "POST", "/api/tasks", `{"description":"`+desc+`","goal":"`+gateTestGoal+`"}`)
		if code != 201 {
			t.Fatalf("create task = %d %v", code, body)
		}
		tid, _ := body["id"].(string)
		g.cleanupTask(t, tid)
		task, _ := g.m.Task(tid)
		return tid, task.ExpID
	}
	aTid, aExp := mkTask(aTok, "A ws")
	bTid, _ := mkTask(bTok, "B ws")

	// Seed files on disk: A's and B's task dirs, an A exploration transcript, and
	// a shared non-attributable draft.
	write := func(rel, content string) {
		p := filepath.Join(g.m.dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("tasks/"+aTid+"/a.txt", "A secret")
	write("tasks/"+bTid+"/b.txt", "B secret")
	write(fmt.Sprintf("transcripts/exp%d-main.jsonl", aExp), "A transcript")
	write("drafts/tok123/secret.txt", "draft")

	// Listing tasks/ : A sees its own task dir, not B's.
	names := func(tok, path string) map[string]bool {
		body := getObj(t, g, tok, "/api/workspace/list?path="+path)
		out := map[string]bool{}
		for _, e := range asList(body["entries"]) {
			if m, _ := e.(map[string]any); m != nil {
				out[fmt.Sprint(m["name"])] = true
			}
		}
		return out
	}
	aTasks := names(aTok, "tasks")
	if !aTasks[aTid] || aTasks[bTid] {
		t.Fatalf("A tasks listing wrong: own=%v other=%v", aTasks[aTid], aTasks[bTid])
	}

	// Read: A reads its own task file. Transcripts are server-internal and
	// denied to everyone (workspacePathDenied), so even the owner cannot read
	// its own exploration transcript through the workspace API.
	if code, _ := g.doAs(t, aTok, "GET", "/api/workspace/read?path=tasks/"+aTid+"/a.txt", ""); code != 200 {
		t.Fatalf("A read own file = %d, want 200", code)
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/workspace/read?path="+fmt.Sprintf("transcripts/exp%d-main.jsonl", aExp), ""); code != 400 {
		t.Fatalf("A read own transcript = %d, want 400 (transcripts are denied for all)", code)
	}
	// Even an admin is denied the transcript: the deny lives in
	// workspacePathDenied (role-independent), not in the per-user gate. If this
	// returned 200 the user's 400 above would be a per-user-gate artifact, not
	// the intended blanket transcript lockdown.
	if code, _ := g.do(t, "GET", "/api/workspace/read?path="+fmt.Sprintf("transcripts/exp%d-main.jsonl", aExp), ""); code != 400 {
		t.Fatalf("admin read transcript = %d, want 400 (transcripts are denied for all)", code)
	}
	if code, _ := g.doAs(t, bTok, "GET", "/api/workspace/read?path=tasks/"+aTid+"/a.txt", ""); code != 400 {
		t.Fatalf("B read A's file = %d, want 400 (denied)", code)
	}
	// Traversal must be classified on the canonical path: B owns bTid, but
	// escaping into A's task via ".." is still denied.
	if code, _ := g.doAs(t, bTok, "GET", "/api/workspace/read?path=tasks/"+bTid+"/../"+aTid+"/a.txt", ""); code != 400 {
		t.Fatalf("B read A's file via traversal = %d, want 400 (denied)", code)
	}

	// Shared non-attributable area (drafts) is denied to a non-admin.
	if code, _ := g.doAs(t, aTok, "GET", "/api/workspace/list?path=drafts", ""); code != 400 {
		t.Fatalf("A list drafts = %d, want 400 (denied)", code)
	}

	// Admin reaches another user's file and the shared area.
	if code, _ := g.do(t, "GET", "/api/workspace/read?path=tasks/"+bTid+"/b.txt", ""); code != 200 {
		t.Fatalf("admin read B's file = %d, want 200", code)
	}

	// Stats for another user's task is a 404, never its exploration/goal data.
	if code, _ := g.doAs(t, bTok, "GET", "/api/stats?task="+aTid, ""); code != 404 {
		t.Fatalf("B stats for A's task = %d, want 404 (denied)", code)
	}
	if code, _ := g.doAs(t, aTok, "GET", "/api/stats?task="+aTid, ""); code != 200 {
		t.Fatalf("A stats for own task = %d, want 200", code)
	}

	// Chat session dirs live at sessions/conv-<id>; the owner reaches its own,
	// another user does not (the "conv-" prefix is stripped before the gate).
	conv, err := g.m.pg.CreateConversationOwned("mainagent", "A chat", nil, false, false, aName)
	if err != nil {
		t.Fatalf("create conversation: %v", err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })
	sessRel := "sessions/conv-" + strconv.FormatInt(conv.ID, 10) + "/s.txt"
	write(sessRel, "A session")
	if code, _ := g.doAs(t, aTok, "GET", "/api/workspace/read?path="+sessRel, ""); code != 200 {
		t.Fatalf("A read own session file = %d, want 200", code)
	}
	if code, _ := g.doAs(t, bTok, "GET", "/api/workspace/read?path="+sessRel, ""); code != 400 {
		t.Fatalf("B read A's session file = %d, want 400 (denied)", code)
	}
}
