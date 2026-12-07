package server

import (
	"net/http"
	"strconv"
	"strings"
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
