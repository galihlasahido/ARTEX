package server

import (
	"context"
	"errors"
	"net/http"
	"time"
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

// AuthMethod says how a principal signed in.
type AuthMethod string

const (
	// AuthPassword is a session token from a password login or the first-time
	// setup, backed by a user_sessions row.
	AuthPassword AuthMethod = "password"
	// AuthLegacyToken is a token from a release before session rows. It has
	// no session id, so logout cannot revoke it (legacyTokenOK).
	AuthLegacyToken AuthMethod = "legacy_token"
)

// Principal is the authenticated caller of a request. principalForToken builds
// it from the verified bearer token and its session row only: no header, query
// parameter or body field can set or change it. requireAuth resolves it once
// per request and puts it in the request context; handlers read it with
// requestPrincipal. It is built for each request and never cached.
type Principal struct {
	UserID   int64  // users.id
	Username string // the token subject, equal to the session row's user name
	// SessionID is the token's jti, "" for AuthLegacyToken. It must not be
	// sent to a client: GET /api/me leaves it out.
	SessionID string
	Method    AuthMethod
	IssuedAt  time.Time // the token's iat
	ExpiresAt time.Time // the token's exp
	// Role is the fork authorization role ('admin' or 'user'), resolved from
	// the user's row server-side (principalForToken), never from the token, so
	// a tampered claim cannot escalate privilege. The bootstrap ARTEX and
	// legacy tokens are 'admin'.
	Role string
}

// admin reports whether the caller holds the admin role.
func (p Principal) admin() bool { return p.Role == roleAdmin }

// principal is the lightweight view of the caller that the RBAC / per-user
// isolation gate chain reads (identityFrom). It carries only what the gates
// need; role is taken server-side, never from the token.
type principal struct {
	username string
	role     string
}

func (i principal) admin() bool { return i.role == roleAdmin }

// principalKey is the context key of the request's Principal. It is
// unexported, so only this package can set the value.
type principalKey struct{}

// withPrincipal returns r with p in its context.
func withPrincipal(r *http.Request, p Principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
}

// requestPrincipal returns the principal resolved for r. ok is false when r
// did not pass a session check: a public route, or a handler called directly.
func requestPrincipal(r *http.Request) (Principal, bool) {
	p, ok := r.Context().Value(principalKey{}).(Principal)
	return p, ok
}

// withIdentity stores a gate-chain principal in ctx as the request's Principal
// (the single context identity value). Tests and internal callers use it to
// inject an identity that identityFrom then reads back.
func withIdentity(ctx context.Context, id principal) context.Context {
	return context.WithValue(ctx, principalKey{}, Principal{Username: id.username, Role: id.role})
}

// identityFrom returns the gate-chain view of the Principal that requireAuth
// (or withIdentity) put on the context.
func identityFrom(ctx context.Context) (principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	if !ok {
		return principal{}, false
	}
	return principal{username: p.Username, role: p.Role}, true
}

var (
	// errNoToken: the request has no bearer token.
	errNoToken = errors.New("no session token")
	// errInvalidSession: the token is malformed, expired, signed with another
	// key or for another password version, or its session row is missing,
	// revoked, expired, of another user or of a disabled user.
	errInvalidSession = errors.New("session token is invalid or expired")
)

// authenticate resolves the principal of r from its bearer token (extractToken)
// and the token's session row (principalForToken). This is the only place a
// request's session is checked; everything after it reads requestPrincipal.
func (s *Server) authenticate(r *http.Request) (Principal, error) {
	tok := extractToken(r)
	if tok == "" {
		return Principal{}, errNoToken
	}
	return s.principalForToken(r.Context(), tok)
}

// writeAuthError answers a failed authenticate: 401 without a valid session,
// 503 when the session store could not be read. The console signs out on a
// 401 only, so a database outage must not answer 401.
func writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNoToken):
		writeErr(w, 401, "Unauthorized")
	case errors.Is(err, errInvalidSession):
		writeErr(w, 401, "token is invalid or expired")
	default:
		writeErr(w, 503, errDataSourceUnavailable)
	}
}

// meResponse is the body of GET /api/me: the public fields of a Principal.
// It has no session id and no token.
type meResponse struct {
	ID         int64      `json:"id"`
	Username   string     `json:"username"`
	Role       string     `json:"role"`
	AuthMethod AuthMethod `json:"auth_method"`
	IssuedAt   time.Time  `json:"issued_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
}

// GET /api/me — the signed-in user of the request's session: user id, user
// name, authorization role, how the session was signed in and when its token
// was issued and expires. The session id and the token are never returned.
// Without a valid session requireAuth answers 401, and 503 when the session
// store cannot be read. The answer is not cached (Cache-Control: no-store).
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, meResponse{
		ID:         p.UserID,
		Username:   p.Username,
		Role:       p.Role,
		AuthMethod: p.Method,
		IssuedAt:   p.IssuedAt.UTC(),
		ExpiresAt:  p.ExpiresAt.UTC(),
	})
}
