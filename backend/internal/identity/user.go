package identity

import (
	"errors"
	"fmt"
	"regexp"
)

// User is a platform account. Role, Department, Clearance and AIConsent become ABAC subject attributes.
type User struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	Role         string `json:"role"`
	Department   string `json:"department"`
	Clearance    string `json:"clearance"`
	AIConsent    bool   `json:"ai_consent"`
	Disabled     bool   `json:"disabled"`
	// AttrVersion changes whenever role, department, clearance, consent, disabled state or password change.
	// Sessions remember the version they were created with and die when it moves.
	AttrVersion int `json:"attr_version"`
}

// Roles known to the default policy set.
var Roles = map[string]bool{"analyst": true, "auditor": true, "admin": true, "viewer": true}

var (
	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)
	deptRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	levelRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

// Validate checks field formats. It does not check the password hash beyond being non-empty.
func (u User) Validate() error {
	switch {
	case !idRe.MatchString(u.ID):
		return fmt.Errorf("invalid user id %q", u.ID)
	case !nameRe.MatchString(u.Username):
		return fmt.Errorf("invalid username %q (3-32 chars: a-z 0-9 . _ -)", u.Username)
	case u.PasswordHash == "":
		return errors.New("password hash is required")
	case !Roles[u.Role]:
		return fmt.Errorf("unknown role %q", u.Role)
	case !deptRe.MatchString(u.Department):
		return fmt.Errorf("invalid department %q", u.Department)
	case !levelRe.MatchString(u.Clearance):
		return fmt.Errorf("invalid clearance %q", u.Clearance)
	case u.AttrVersion < 0:
		return errors.New("invalid attribute version")
	}
	return nil
}

// securityRelevantEqual reports whether two versions of a user grant the same access.
func securityRelevantEqual(a, b User) bool {
	return a.Role == b.Role && a.Department == b.Department && a.Clearance == b.Clearance &&
		a.AIConsent == b.AIConsent && a.Disabled == b.Disabled && a.PasswordHash == b.PasswordHash
}
