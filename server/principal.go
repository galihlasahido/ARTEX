package server

import (
	"context"
	"log"
	"strings"
)

// Roles and the bootstrap admin. "ARTEX" is the permanent super-admin whose
// password lives in settings (see auth.go); every other account is a row in the
// users table and carries role 'admin' or 'user'. 'user' reaches the operator
// pages (tasks, chat, findings, traffic, approvals…); 'admin' additionally
// reaches the System configuration pages and user management.
const (
	roleAdmin      = "admin"
	roleUser       = "user"
	bootstrapAdmin = "ARTEX"
)

// principal is who a validated request is acting as. role is taken from the
// server-side record (the users table, or admin for the bootstrap), never from
// the token, so a tampered role claim cannot escalate privilege.
type principal struct {
	username string
	role     string
}

func (i principal) admin() bool { return i.role == roleAdmin }

type ctxKeyID struct{}

func withIdentity(ctx context.Context, id principal) context.Context {
	return context.WithValue(ctx, ctxKeyID{}, id)
}

// identityFrom returns the principal requireAuth put on the request context.
func identityFrom(ctx context.Context) (principal, bool) {
	id, ok := ctx.Value(ctxKeyID{}).(principal)
	return id, ok
}

// userRec is the cached shape of one users-table row for per-request session
// validation without a database hit.
type userRec struct {
	id         int64
	role       string
	active     bool
	pwdVersion int64
}

// reloadUsers refreshes the in-memory mirror of the users table. Called at
// startup and after every user mutation. A read failure leaves the previous
// cache in place rather than locking every non-bootstrap session out.
func (s *Server) reloadUsers() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	list, err := s.m.pg.Users().List()
	if err != nil {
		log.Printf("[auth] reload users: %v", err)
		return
	}
	m := make(map[string]userRec, len(list))
	for _, u := range list {
		m[strings.ToLower(u.Username)] = userRec{id: u.ID, role: u.Role, active: u.Active, pwdVersion: u.PwdVersion}
	}
	s.userMu.Lock()
	s.userCache = m
	s.userMu.Unlock()
}

// lookupUser returns the cached record for a username (case-insensitive). A bare
// &Server{} (as unit tests use) has a nil cache and reports not-found, so the
// bootstrap-admin path in session() never depends on it.
func (s *Server) lookupUser(name string) (userRec, bool) {
	s.userMu.RLock()
	defer s.userMu.RUnlock()
	r, ok := s.userCache[strings.ToLower(name)]
	return r, ok
}
