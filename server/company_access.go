package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Per-user company ownership. Each company is owned by the user that created it;
// an 'admin' (and the ARTEX bootstrap) sees every company, while a 'user' sees
// only the companies it owns or shares through a task group. nkey is unique per
// owner (migration 0031), so two users may keep same-named clients without
// colliding. This file holds the company subset of the access model; task,
// finding and traffic scoping arrive in their own stages.

// requestOwner returns the authenticated caller's username, for recording
// ownership of a resource it creates. It falls back to the bootstrap admin when
// identity is absent (background / degraded paths).
func requestOwner(r *http.Request) string {
	if id, ok := identityFrom(r.Context()); ok && id.username != "" {
		return id.username
	}
	return bootstrapAdmin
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
// company-keyed data (assets, traffic hosts) in later stages.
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

// companyIDSet flattens the accessible-company map to a slice (unordered).
func companyIDSet(ids map[int64]bool) []int64 {
	out := make([]int64, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out
}
