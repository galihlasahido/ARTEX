package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Per-user task access. A task records its owner (the username that created it)
// and an optional group. An 'admin' (and the ARTEX bootstrap) accesses every
// task; a 'user' accesses only the tasks it owns or that belong to a task group
// it is a member of. taskAccessOK gates every /api/tasks/{numeric id}... route
// centrally (from requirePerm, where identity is guaranteed); listTasks and the
// batch handlers filter their lists the same way via accessibleTasks/deniesTask.

// canAccessTask reports whether principal p may access task t.
func (s *Server) canAccessTask(p principal, t *Task) bool {
	if p.admin() {
		return true
	}
	if t == nil {
		return false
	}
	if t.Owner != "" && strings.EqualFold(t.Owner, p.username) { // Owner is set once at creation
		return true
	}
	if gid := t.groupID(); gid != nil {
		member, _ := s.m.PG().IsTaskGroupMember(*gid, p.username)
		return member
	}
	return false
}

// groupID returns the task's group under the lifecycle lock (it changes via
// setGroupID).
func (t *Task) groupID() *int64 {
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.GroupID
}

// setGroupID updates the in-memory group after a persisted change.
func (t *Task) setGroupID(gid *int64) {
	t.lifecycleMu.Lock()
	t.GroupID = gid
	t.lifecycleMu.Unlock()
}

// taskAccessOK gates a per-task route for the resolved principal. requirePerm
// calls it after the role check, so identity is present. It keys off the matched
// route pattern (not the raw path): only a pattern that routes on {id} under
// /api/tasks is gated, and the id segment is parsed exactly as the handlers do
// (strconv.ParseInt, which accepts "+8"/"08"), so a non-canonical id cannot slip
// past the gate and still resolve a task inside the handler. Admin passes. For a
// non-admin, a task held by the manager is checked directly; one the manager
// does not hold (archived) is checked against the DB owner/group so an archived
// task cannot leak; a task with no DB row passes through to a 404. Returns 403
// (not 404) on denial, matching the task access contract.
func (s *Server) taskAccessOK(w http.ResponseWriter, r *http.Request, p principal, pattern string) bool {
	if p.admin() || !strings.Contains(pattern, "/api/tasks/{id}") {
		return true
	}
	nid, ok := taskPathNumericID(r.URL.Path)
	if !ok {
		// The segment is not a numeric id: a handler using ParseInt errors and a
		// string lookup misses, so there is no task to protect.
		return true
	}
	id := strconv.FormatInt(nid, 10)
	if t, ok := s.m.Task(id); ok {
		if s.canAccessTask(p, t) {
			return true
		}
		writeErr(w, 403, "you do not have access to this task")
		return false
	}
	// Not in the manager: fall back to the DB (archived tasks).
	owner, groupID, found, err := s.m.PG().TaskOwnerGroup(nid)
	if err != nil {
		writeErr(w, 500, "task access check failed")
		return false
	}
	if !found {
		return true // no row: let the handler answer its own 404
	}
	if owner != "" && strings.EqualFold(owner, p.username) {
		return true
	}
	if groupID != nil {
		if member, _ := s.m.PG().IsTaskGroupMember(*groupID, p.username); member {
			return true
		}
	}
	writeErr(w, 403, "you do not have access to this task")
	return false
}

// taskPathNumericID parses the id segment of a /api/tasks/{id}... path with the
// same strconv.ParseInt the handlers use, so the gate and the handler agree on
// which task the request names. ok is false when the path has no segment or a
// non-numeric one (a collection verb like "control" or "category").
func taskPathNumericID(path string) (int64, bool) {
	const pfx = "/api/tasks/"
	if !strings.HasPrefix(path, pfx) {
		return 0, false
	}
	seg := path[len(pfx):]
	if i := strings.IndexByte(seg, '/'); i >= 0 {
		seg = seg[:i]
	}
	n, err := strconv.ParseInt(seg, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// deniesTask reports whether the caller may NOT access task t — used by the
// batch handlers, whose collection path taskAccessOK does not cover, to skip
// tasks the caller does not own.
func (s *Server) deniesTask(r *http.Request, t *Task) bool {
	p, ok := identityFrom(r.Context())
	return ok && !s.canAccessTask(p, t)
}

// scopedTask resolves the ?task= param (or the active task when absent) and
// enforces per-user access: a task the caller cannot reach resolves to nil, so
// the handler's existing "no task" branch runs (an empty page or a 404) instead
// of exposing another tenant's exploration data. The /api/exploration/*?task=
// and report/chat routes are not /api/tasks/{id} paths, so taskAccessOK does not
// cover them; this is their gate. Admin and the ARTEX bootstrap are never denied.
func (s *Server) scopedTask(r *http.Request) *Task {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t != nil && s.deniesTask(r, t) {
		return nil
	}
	return t
}

// canAccessTaskID reports task access for a numeric task id (live or archived).
// It delegates to the finding-task resolver, which already handles the
// archived-task owner/group fallback (the tasks row survives archiving).
func (s *Server) canAccessTaskID(r *http.Request, taskID int64) bool {
	return s.canAccessFindingTask(r, &taskID)
}

// canAccessChatSession reports whether the caller may reach a chat session dir
// (sessions/<id>). Admin reaches any; a 'user' reaches only its own
// conversation's session (id is "conv-<id>"), never a non-conversation run.
func (s *Server) canAccessChatSession(r *http.Request, sessionID string) bool {
	if p, ok := identityFrom(r.Context()); ok && p.admin() {
		return true
	}
	raw, isConv := strings.CutPrefix(sessionID, "conv-")
	if !isConv {
		return false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return false
	}
	return s.canAccessConversation(r, n)
}

// restrictedCaller reports whether the request is from an authenticated non-admin
// ('user' role) — the callers who must not see fleet-wide aggregates.
func (s *Server) restrictedCaller(r *http.Request) bool {
	p, ok := identityFrom(r.Context())
	return ok && !p.admin()
}

// canAccessSideRequest reports whether the caller may read/cancel a side-question
// request, gating on its owning conversation or task. found is false when no such
// request exists (so the handler can answer its own 404 without leaking access).
func (s *Server) canAccessSideRequest(r *http.Request, requestID string) (allowed, found bool) {
	convID, taskID, found, err := s.m.pg.SideRequestParent(r.Context(), requestID)
	if err != nil || !found {
		return false, found
	}
	switch {
	case convID != nil:
		return s.canAccessConversation(r, *convID), true
	case taskID != nil:
		return s.canAccessTaskID(r, *taskID), true
	default:
		// Parentless row should be impossible (schema CHECK); admin only.
		p, ok := identityFrom(r.Context())
		return ok && p.admin(), true
	}
}

// archiveRestrict returns the owner and group ids to scope a task-archive list
// for the caller: empty owner for an admin (no restriction), else the caller's
// username and its group ids.
func (s *Server) archiveRestrict(r *http.Request) (owner string, groups []int64) {
	p, ok := identityFrom(r.Context())
	if !ok || p.admin() {
		return "", nil
	}
	if s.m != nil && s.m.PG() != nil {
		groups, _ = s.m.PG().GroupsForUser(p.username)
	}
	return p.username, groups
}

// archiveIDFromPath parses the id segment of a /api/task-archives/{id}... path
// with the same parser the handlers use (pathInt = strconv.ParseInt).
func archiveIDFromPath(path string) (int64, bool) {
	const pfx = "/api/task-archives/"
	if !strings.HasPrefix(path, pfx) {
		return 0, false
	}
	seg := path[len(pfx):]
	if i := strings.IndexByte(seg, '/'); i >= 0 {
		seg = seg[:i]
	}
	n, err := strconv.ParseInt(seg, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// archiveAccessOK gates the /api/task-archives/{id}... routes (get, restore,
// delete), which key on archive id and so are not covered by taskAccessOK. The
// archive's task owner/group decides access; admin passes.
func (s *Server) archiveAccessOK(w http.ResponseWriter, r *http.Request, p principal, pattern string) bool {
	if p.admin() || !strings.Contains(pattern, "/api/task-archives/{id}") {
		return true
	}
	nid, ok := archiveIDFromPath(r.URL.Path)
	if !ok {
		writeErr(w, 400, "invalid archive id")
		return false
	}
	taskID, found, err := s.m.PG().ArchiveTaskID(nid)
	if err != nil {
		writeErr(w, 500, "archive access check failed")
		return false
	}
	if !found {
		return true // no archive row: let the handler answer its own 404
	}
	if s.canAccessTaskID(r, taskID) {
		return true
	}
	writeErr(w, 403, "you do not have access to this archive")
	return false
}

// accessibleTasks filters a task list to those the principal may access.
func (s *Server) accessibleTasks(p principal, tasks []*Task) []*Task {
	if p.admin() {
		return tasks
	}
	out := make([]*Task, 0, len(tasks))
	for _, t := range tasks {
		if s.canAccessTask(p, t) {
			out = append(out, t)
		}
	}
	return out
}

// Per-user finding access. A finding belongs to a task (or to none), and its
// visibility follows that task's owner/group. Findings live under
// /api/exploration, so there is no /api/tasks/{id} gate on them: the single
// /api/exploration/findings/{id}... routes are gated centrally by
// findingAccessOK (from requirePerm), and the collection routes (list, groups,
// stats, asset-tree, export, bulk-*) narrow their queries with
// restrictFindingFilter / accessibleFindingIDs instead.

// findingAccessOK gates a single-finding route for the resolved principal. Like
// taskAccessOK it keys off the matched route pattern and parses the id the same
// way the handlers do (atoiDefault/ParseInt, which accept "+8"/"08"), so a
// non-canonical id cannot slip past the gate and still resolve a finding inside
// the handler. Admin passes. A finding with no row passes through to the
// handler's own 404; one whose task the caller cannot see is refused with 403.
func (s *Server) findingAccessOK(w http.ResponseWriter, r *http.Request, p principal, pattern string) bool {
	if p.admin() || !strings.Contains(pattern, "/api/exploration/findings/{id}") {
		return true
	}
	nid, ok := findingIDFromPath(r.URL.Path)
	if !ok {
		// The pattern names a finding by {id} but the segment is not a numeric
		// id. The handler (atoiDefault = strconv.Atoi) rejects it too, so there
		// is no finding to protect; deny the non-admin outright rather than pass
		// through, so the gate never depends on the two parsers staying in step.
		writeErr(w, 400, "bad finding id")
		return false
	}
	taskID, found, err := s.m.PG().FindingTaskID(nid)
	if err != nil {
		writeErr(w, 500, "finding access check failed")
		return false
	}
	if !found {
		return true // no finding: let the handler answer its own 404
	}
	if s.canAccessFindingTask(r, taskID) {
		return true
	}
	writeErr(w, 403, "you do not have access to this finding")
	return false
}

// findingIDFromPath parses the id segment of an /api/exploration/findings/{id}...
// path with the same strconv leniency the handlers use, so the gate and the
// handler name the same finding. ok is false when the path has no id segment or
// a non-numeric one (a collection route like "groups", "stats" or "export").
func findingIDFromPath(path string) (int64, bool) {
	const pfx = "/api/exploration/findings/"
	if !strings.HasPrefix(path, pfx) {
		return 0, false
	}
	seg := path[len(pfx):]
	if i := strings.IndexByte(seg, '/'); i >= 0 {
		seg = seg[:i]
	}
	n, err := strconv.ParseInt(seg, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// canAccessFindingTask reports whether the caller may see a finding whose task
// is taskID (nil = the finding has no task → admin-only). Admin sees all. A task
// the manager does not hold (archived/deleted) is refused for a non-admin, so a
// finding of a vanished task cannot leak.
func (s *Server) canAccessFindingTask(r *http.Request, taskID *int64) bool {
	p, ok := identityFrom(r.Context())
	if !ok || p.admin() {
		return true
	}
	if taskID == nil {
		return false // a finding with no task is not owned by any user
	}
	if t, found := s.m.Task(strconv.FormatInt(*taskID, 10)); found {
		return s.canAccessTask(p, t)
	}
	// The task is archived or not loaded: check the DB owner/group so this gate
	// agrees with FindingFilter.where() (which reads the tasks table). Otherwise
	// the owner could list and export a finding but get a 403 opening it.
	owner, groupID, found, err := s.m.PG().TaskOwnerGroup(*taskID)
	if err != nil || !found {
		return false
	}
	if owner != "" && strings.EqualFold(owner, p.username) {
		return true
	}
	if groupID != nil {
		if member, _ := s.m.PG().IsTaskGroupMember(*groupID, p.username); member {
			return true
		}
	}
	return false
}

// restrictFindingFilter narrows a findings query to the caller's own / group
// tasks when the caller is a non-admin. Findings collection handlers must call
// this before running the query. requirePerm guarantees an identity on these
// routes, so an absent one (or an admin) means no restriction.
func (s *Server) restrictFindingFilter(r *http.Request, f *db.FindingFilter) {
	p, ok := identityFrom(r.Context())
	if !ok || p.admin() {
		return
	}
	f.RestrictOwner = p.username
	if gids, err := s.m.PG().GroupsForUser(p.username); err == nil {
		f.RestrictGroupIDs = gids
	}
}

// accessibleFindingIDs narrows a caller-supplied list of finding ids (from a
// bulk request body) to those the caller may act on. Admin keeps all; a DB
// error fails closed (nil).
func (s *Server) accessibleFindingIDs(r *http.Request, ids []int64) []int64 {
	p, ok := identityFrom(r.Context())
	if !ok || p.admin() {
		return ids
	}
	gids, _ := s.m.PG().GroupsForUser(p.username)
	out, err := s.m.PG().FilterAccessibleFindingIDs(ids, p.username, gids)
	if err != nil {
		return nil // fail closed
	}
	return out
}

// taskScope is a caller's set of accessible task ids, computed once per request.
// Operator-data pages (approvals, tool execution, LLM records) list rows across
// every task; a non-admin may see only the rows of tasks it owns or shares a
// group with, so these handlers narrow their queries through a taskScope rather
// than a group lookup per row. GroupsForUser is read once here.
type taskScope struct {
	admin bool
	ids   map[string]bool // accessible task ids (empty for an admin — admin short-circuits)
	exps  map[int64]bool  // the same tasks' exploration ids (for command/tool-execution scoping)
	convs map[int64]bool  // the caller's own chat conversation ids (for chat-originated approvals)
}

// requestTaskScope builds the caller's task scope. An absent identity is treated
// as a restricted caller with no accessible tasks (fail closed).
func (s *Server) requestTaskScope(r *http.Request) taskScope {
	p, ok := identityFrom(r.Context())
	if !ok {
		return taskScope{ids: map[string]bool{}, exps: map[int64]bool{}}
	}
	if p.admin() {
		return taskScope{admin: true}
	}
	gids, _ := s.m.PG().GroupsForUser(p.username)
	groups := make(map[int64]bool, len(gids))
	for _, g := range gids {
		groups[g] = true
	}
	ids := map[string]bool{}
	exps := map[int64]bool{}
	for _, t := range s.m.List() {
		own := t.Owner != "" && strings.EqualFold(t.Owner, p.username)
		if !own {
			if gid := t.groupID(); gid == nil || !groups[*gid] {
				continue
			}
		}
		ids[t.ID] = true
		exps[t.ExpID] = true
	}
	convs := map[int64]bool{}
	if s.m.PG() != nil {
		if cids, err := s.m.PG().ConversationIDsForOwner(p.username); err == nil {
			for _, id := range cids {
				convs[id] = true
			}
		}
	}
	return taskScope{ids: ids, exps: exps, convs: convs}
}

// restricted reports whether the caller is narrowed to a subset of tasks.
func (sc taskScope) restricted() bool { return !sc.admin }

// allowsTask reports whether the caller may see data belonging to task id.
func (sc taskScope) allowsTask(id string) bool { return sc.admin || sc.ids[id] }

// allowsPending reports whether the caller may see an approval row. A
// task-originated approval is scoped to the caller's tasks; a chat-originated
// approval (nil task_id) is scoped to the caller's own conversations. A row with
// neither is admin-only.
func (sc taskScope) allowsPending(taskID *string, convID *int64) bool {
	if sc.admin {
		return true
	}
	if taskID != nil {
		return sc.ids[*taskID]
	}
	return convID != nil && sc.convs[*convID]
}

// convIDList returns the caller's own conversation ids (unordered).
func (sc taskScope) convIDList() []int64 {
	out := make([]int64, 0, len(sc.convs))
	for id := range sc.convs {
		out = append(out, id)
	}
	return out
}

// allowsOptionalTask reports whether the caller may see a row tied to taskID.
// An empty id means the row has no owning task (chat / system LLM calls, whose
// request/response bodies would leak across users), so it is admin-only.
func (sc taskScope) allowsOptionalTask(taskID string) bool {
	if sc.admin {
		return true
	}
	return taskID != "" && sc.ids[taskID]
}

// dbScope projects the request scope onto the db layer for cross-task operator
// listings (tool executions, LLM records).
func (sc taskScope) dbScope() db.Scope {
	return db.Scope{Restrict: sc.restricted(), ExpIDs: sc.expIDList(), TaskIDs: sc.taskIDList()}
}

// taskIDList returns the accessible task ids (unordered); empty for a restricted
// caller with no tasks.
func (sc taskScope) taskIDList() []string {
	out := make([]string, 0, len(sc.ids))
	for id := range sc.ids {
		out = append(out, id)
	}
	return out
}

// expIDList returns the accessible tasks' exploration ids (unordered).
func (sc taskScope) expIDList() []int64 {
	out := make([]int64, 0, len(sc.exps))
	for id := range sc.exps {
		out = append(out, id)
	}
	return out
}

// canAccessConversation reports whether the caller owns (or is admin for) a chat
// conversation. An absent identity, an unknown conversation, or a non-owner
// non-admin is denied (fail closed).
func (s *Server) canAccessConversation(r *http.Request, convID int64) bool {
	p, ok := identityFrom(r.Context())
	if !ok {
		return false
	}
	if p.admin() {
		return true
	}
	if s.m == nil || s.m.PG() == nil {
		return false
	}
	owner, err := s.m.PG().ConversationOwner(convID)
	return err == nil && owner != "" && strings.EqualFold(owner, p.username)
}

// canAccessConversationOwner is canAccessConversation for an already-loaded
// conversation (no second DB read): admin, or the owner, passes.
func (s *Server) canAccessConversationOwner(r *http.Request, c *db.Conversation) bool {
	p, ok := identityFrom(r.Context())
	if !ok {
		return false
	}
	return p.admin() || (c.Owner != "" && strings.EqualFold(c.Owner, p.username))
}
