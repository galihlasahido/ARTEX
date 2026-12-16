package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// User-account management (admin). The bootstrap "ARTEX" super-admin lives in
// settings (auth.go) and seeds a break-glass users row (migration 0029); every
// account below is a users-table row with role 'admin' or 'user'. The identity
// plumbing (Principal, roles, the session cache) is in principal.go / auth.go;
// the role gate is in rbac.go. A mutation that revokes access (role change,
// disable, delete, password reset) drops the in-process session cache with
// sessCache.revokedAll so it takes effect at once.

// validateComplexPassword extends validatePassword (length bounds) with a
// complexity rule for user accounts, applied when a password is set on create,
// on an admin reset, or when a user changes their own: at least one lowercase
// letter, one uppercase letter, one digit, and one symbol. Returns "" when ok,
// otherwise a reason to show.
func validateComplexPassword(pw string) string {
	if msg := validatePassword(pw); msg != "" {
		return msg
	}
	var lower, upper, digit, symbol bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			symbol = true
		}
	}
	if !lower || !upper || !digit || !symbol {
		return "Password must include an uppercase letter, a lowercase letter, a digit, and a symbol"
	}
	return ""
}

// validateUsername returns "" when ok, otherwise a reason to show. The bootstrap
// name is reserved.
func validateUsername(u string) string {
	u = strings.TrimSpace(u)
	if len(u) < 3 || len(u) > 32 {
		return "Username must be 3–32 characters"
	}
	if strings.EqualFold(u, bootstrapAdmin) {
		return "That username is reserved"
	}
	for _, r := range u {
		ok := r == '_' || r == '-' || r == '.' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return "Username may contain only letters, digits, and _-."
		}
	}
	return ""
}

// userDTO is the client-facing shape of an account; the password hash is never
// included. Active is derived from the row's disabled_at.
type userDTO struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	Active    bool   `json:"active"`
	CreatedAt int64  `json:"created_at"`
}

func toUserDTO(u *db.User) userDTO {
	return userDTO{ID: u.ID, Username: u.Username, Role: u.Role, Active: u.DisabledAt == nil, CreatedAt: u.CreatedAt.Unix()}
}

// GET /api/users — list additional accounts (admin). The bootstrap ARTEX admin
// is seeded as a break-glass row and is listed like any other.
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 500, "list users: "+err.Error())
		return
	}
	out := make([]userDTO, 0, len(list))
	for _, u := range list {
		out = append(out, toUserDTO(u))
	}
	writeJSON(w, 200, out)
}

// POST /api/users — create a local account (admin).
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if msg := validateUsername(req.Username); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = roleUser
	}
	if role != roleAdmin && role != roleUser {
		writeErr(w, 400, "Role must be 'admin' or 'user'")
		return
	}
	if msg := validateComplexPassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	u, err := pg.CreateUser(db.NewUser{
		Username:     strings.TrimSpace(req.Username),
		PasswordHash: string(hash),
		Source:       db.UserSourceLocal,
		Role:         role,
	})
	if err != nil {
		s.userMutationError(w, err)
		return
	}
	writeJSON(w, 201, toUserDTO(u))
}

// PATCH /api/users/{id} — change role, enable/disable, or reset the password of
// an account (admin). Any combination of the three fields.
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "Invalid user id")
		return
	}
	var req struct {
		Role     *string `json:"role"`
		Active   *bool   `json:"active"`
		Password *string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Role == nil && req.Active == nil && req.Password == nil {
		writeErr(w, 400, "Nothing to update")
		return
	}
	changed := false
	if req.Role != nil {
		role := strings.TrimSpace(*req.Role)
		if role != roleAdmin && role != roleUser {
			writeErr(w, 400, "Role must be 'admin' or 'user'")
			return
		}
		ok, err := pg.SetUserRole(id, role)
		if err != nil {
			s.userMutationError(w, err)
			return
		}
		if !ok {
			writeErr(w, 404, "User not found")
			return
		}
		changed = true
	}
	if req.Password != nil {
		if msg := validateComplexPassword(*req.Password); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, 500, "Password encryption failed")
			return
		}
		ok, err := pg.SetUserPassword(id, string(hash))
		if err != nil {
			s.userMutationError(w, err)
			return
		}
		if !ok {
			writeErr(w, 404, "User not found")
			return
		}
		// A password change signs the account out everywhere.
		if _, err := pg.RevokeUserSessions(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.Active != nil {
		var ok bool
		var err error
		if *req.Active {
			ok, err = pg.EnableUser(id)
		} else {
			ok, err = pg.DisableUser(id)
		}
		if err != nil {
			s.userMutationError(w, err)
			return
		}
		if !ok {
			writeErr(w, 404, "User not found")
			return
		}
		changed = true
	}
	if changed {
		s.sessCache.revokedAll()
	}
	u, err := pg.GetUserByID(id)
	if err != nil {
		writeErr(w, 500, "reload user: "+err.Error())
		return
	}
	if u == nil {
		writeErr(w, 404, "User not found")
		return
	}
	writeJSON(w, 200, toUserDTO(u))
}

// DELETE /api/users/{id} — remove an account (admin). The bootstrap ARTEX admin
// is a break-glass row and is refused by the store (ErrLastBreakGlass is not
// reached because break-glass rows are protected at the DB layer).
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "Invalid user id")
		return
	}
	ok, err := pg.DeleteUser(id)
	if err != nil {
		s.userMutationError(w, err)
		return
	}
	if !ok {
		writeErr(w, 404, "User not found")
		return
	}
	s.sessCache.revokedAll()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) userMutationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrUsernameTaken):
		writeErr(w, 409, "That username already exists")
	case errors.Is(err, db.ErrUserInvalid):
		writeErr(w, 400, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}
