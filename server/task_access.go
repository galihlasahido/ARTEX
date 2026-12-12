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
