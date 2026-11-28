package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Per-user task access. A task records its owner (the username that created it).
// An 'admin' (and the ARTEX bootstrap admin) accesses every task; a 'user' may
// access only the tasks it owns or that belong to a task group it is a member
// of. taskGate enforces this on every /api/tasks/{id} route centrally, and
// listTasks filters the list the same way.

// requestOwner returns the authenticated caller's username, for recording task
// ownership. It falls back to the bootstrap admin when identity is absent.
func requestOwner(r *http.Request) string {
	if id, ok := identityFrom(r.Context()); ok && id.username != "" {
		return id.username
	}
	return bootstrapAdmin
}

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
// setTaskGroup).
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

// taskGate refuses a non-admin caller access to a task it may not see, on every
// /api/tasks/{numeric id}... route. Collection routes (/api/tasks,
// /api/tasks/category/..., /api/tasks/control/..., /api/tasks/archive/...) pass
// through: the list is filtered in listTasks and the batch handlers filter their
// ids. requireAuth has already put the identity in the context.
func (s *Server) taskGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := taskIDFromPath(r.URL.Path)
		if id == "" {
			next.ServeHTTP(w, r)
			return
		}
		p, ok := identityFrom(r.Context())
		if !ok || p.admin() {
			next.ServeHTTP(w, r)
			return
		}
		t, found := s.m.Task(id)
		if !found {
			next.ServeHTTP(w, r) // let the handler answer 404
			return
		}
		if !s.canAccessTask(p, t) {
			writeErr(w, 403, "you do not have access to this task")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// findingGate refuses a non-admin caller access to a single finding whose task
// it may not see, on every /api/exploration/findings/{id}... route. The
// collection routes (groups, stats, asset-tree, export, bulk-*) pass through:
// they are already narrowed by restrictFindingFilter.
func (s *Server) findingGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := findingIDFromPath(r.URL.Path)
		if id == 0 {
			next.ServeHTTP(w, r)
			return
		}
		p, ok := identityFrom(r.Context())
		if !ok || p.admin() {
			next.ServeHTTP(w, r)
			return
		}
		taskID, found, err := s.m.PG().FindingTaskID(id)
		if err != nil || !found {
			next.ServeHTTP(w, r) // let the handler answer (404/500)
			return
		}
		if !s.canAccessFindingTask(r, taskID) {
			writeErr(w, 403, "you do not have access to this finding")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// findingIDFromPath returns the numeric finding id in
// /api/exploration/findings/{id}... or 0 for a collection route.
func findingIDFromPath(path string) int64 {
	const pfx = "/api/exploration/findings/"
	if !strings.HasPrefix(path, pfx) {
		return 0
	}
	seg := path[len(pfx):]
	if i := strings.IndexByte(seg, '/'); i >= 0 {
		seg = seg[:i]
	}
	n, err := strconv.ParseInt(seg, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// taskIDFromPath returns the numeric task id in /api/tasks/{id}... or "" when
// the path is not a per-task route (a collection verb like "category" or
// "control" is not an id).
func taskIDFromPath(path string) string {
	const pfx = "/api/tasks/"
	if !strings.HasPrefix(path, pfx) {
		return ""
	}
	seg := path[len(pfx):]
	if i := strings.IndexByte(seg, '/'); i >= 0 {
		seg = seg[:i]
	}
	if seg == "" {
		return ""
	}
	for _, c := range seg {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return seg
}

// deniesTask reports whether the caller may NOT access task t — used by the
// batch handlers, whose collection path taskGate does not cover, to skip tasks
// the caller does not own.
func (s *Server) deniesTask(r *http.Request, t *Task) bool {
	p, ok := identityFrom(r.Context())
	return ok && !s.canAccessTask(p, t)
}

// restrictFindingFilter narrows a findings query to the caller's own / group
// tasks when the caller is not an admin. Findings live under /api/exploration,
// outside taskGate, so each findings handler must call this.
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

// canAccessFindingTask reports whether the caller may see a finding that belongs
// to task taskID (nil = no task → admin-only). Admin sees all.
func (s *Server) canAccessFindingTask(r *http.Request, taskID *int64) bool {
	p, ok := identityFrom(r.Context())
	if !ok || p.admin() {
		return true
	}
	if taskID == nil {
		return false // a finding with no task is not owned by any user
	}
	t, found := s.m.Task(strconv.FormatInt(*taskID, 10))
	if !found {
		return false
	}
	return s.canAccessTask(p, t)
}

// accessibleFindingIDs narrows a list of finding ids (from a bulk request body)
// to those the caller may act on. Admin keeps all.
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

// companyAccess builds the caller's company access set: admin sees all; a user
// sees companies it owns or shares through a task group. An absent identity is
// restricted to nothing (fail closed).
func (s *Server) companyAccess(r *http.Request) db.CompanyAccess {
	p, ok := identityFrom(r.Context())
	if !ok {
		return db.CompanyAccess{Owner: ""} // no identity: '' matches no real owner (all are backfilled/non-empty)
	}
	if p.admin() {
		return db.CompanyAccess{Admin: true}
	}
	var gids []int64
	if s.m != nil && s.m.PG() != nil {
		gids, _ = s.m.PG().GroupsForUser(p.username)
	}
	return db.CompanyAccess{Owner: p.username, GroupIDs: gids}
}

// canAccessCompany reports whether the caller may see / mutate company id. Admin
// and the owner pass; a group member passes when the company is shared with a
// group the caller belongs to. A missing company returns false (handlers answer
// 404 separately where needed).
func (s *Server) canAccessCompany(r *http.Request, companyID int64) bool {
	p, ok := identityFrom(r.Context())
	if !ok {
		return false
	}
	if p.admin() {
		return true
	}
	owner, groupID, err := s.m.PG().Companies().CompanyOwner(companyID)
	if err != nil || owner == "" {
		return false
	}
	if strings.EqualFold(owner, p.username) {
		return true
	}
	if groupID != nil {
		member, _ := s.m.PG().IsTaskGroupMember(*groupID, p.username)
		return member
	}
	return false
}

// accessibleCompanyIDs returns the set of company ids the caller may see, plus a
// restricted flag (false for an admin → no company narrowing). Used to scope
// company-keyed data (assets, traffic hosts).
func (s *Server) accessibleCompanyIDs(r *http.Request) (ids map[int64]bool, restricted bool) {
	access := s.companyAccess(r)
	if access.Admin {
		return nil, false
	}
	if s.m == nil || s.m.PG() == nil {
		return map[int64]bool{}, true // no DB: restricted to nothing (degraded/test path)
	}
	list, err := s.m.PG().Companies().AccessibleCompanyIDs(access)
	ids = make(map[int64]bool, len(list))
	if err == nil {
		for _, id := range list {
			ids[id] = true
		}
	}
	return ids, true
}

// accessibleTrafficHosts returns the hosts a caller may see traffic for (the
// hosts of its accessible companies' assets) and whether the caller is
// restricted. Traffic has no owner column, so host membership is the only lever;
// a restricted caller with no hosts sees nothing. Admin → (nil, false).
func (s *Server) accessibleTrafficHosts(r *http.Request) (hosts []string, restricted bool) {
	ids, restricted := s.accessibleCompanyIDs(r)
	if !restricted {
		return nil, false
	}
	if s.m == nil || s.m.PG() == nil {
		return nil, true
	}
	hosts, _ = s.m.PG().Assets().HostsForCompanies(companyIDSet(ids))
	return hosts, true
}

// hostAllowed reports whether host is in the restricted caller's accessible set.
func hostAllowed(host string, hosts []string) bool {
	for _, h := range hosts {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

// canAccessConversation reports whether the caller owns (or is admin for) a chat
// conversation. Conversations are private to their creator.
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

// companyIDSet flattens the accessible-company map to a slice (unordered).
func companyIDSet(ids map[int64]bool) []int64 {
	out := make([]int64, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out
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
