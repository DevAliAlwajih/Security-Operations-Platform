// Package identity holds users, password hashing and login throttling. Standard library only.
package identity

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultIterations follows the OWASP guidance for PBKDF2-HMAC-SHA256.
	DefaultIterations = 600_000
	// MaxIterations bounds the work a stored (possibly hostile) hash can demand from the server.
	MaxIterations    = 5_000_000
	MinPasswordRunes = 12
	MaxPasswordBytes = 128 // longer inputs are rejected before hashing (CPU bound)
	saltLen          = 16
	keyLen           = 32
	scheme           = "pbkdf2-sha256"
)

// Hasher creates and checks password hashes. The zero value uses DefaultIterations.
type Hasher struct{ Iterations int }

func (h Hasher) iterations() int {
	if h.Iterations <= 0 {
		return DefaultIterations
	}
	return h.Iterations
}

var b64 = base64.RawStdEncoding

// Hash returns "pbkdf2-sha256$<iterations>$<salt>$<key>" with a fresh random salt.
func (h Hasher) Hash(password string) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", errors.New("password too long")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	it := h.iterations()
	key, err := pbkdf2.Key(sha256.New, password, salt, it, keyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s$%d$%s$%s", scheme, it, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify reports whether password matches the encoded hash. A malformed or hostile encoding is an error,
// never a match. Over-long passwords simply do not match.
func (h Hasher) Verify(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != scheme {
		return false, errors.New("unsupported password hash format")
	}
	it, err := strconv.Atoi(parts[1])
	if err != nil || it < 1 || it > MaxIterations {
		return false, errors.New("password hash iteration count out of range")
	}
	salt, err := b64.DecodeString(parts[2])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false, errors.New("invalid password hash salt")
	}
	want, err := b64.DecodeString(parts[3])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false, errors.New("invalid password hash key")
	}
	if len(password) > MaxPasswordBytes {
		return false, nil
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, it, len(want))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// NeedsRehash is true when the stored hash uses fewer iterations than the current setting.
func (h Hasher) NeedsRehash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 {
		return true
	}
	it, err := strconv.Atoi(parts[1])
	return err != nil || it < h.iterations()
}

// ValidatePassword enforces the password policy for new passwords: length over composition rules.
func ValidatePassword(password, username string) error {
	if len(password) > MaxPasswordBytes {
		return fmt.Errorf("password must be at most %d bytes", MaxPasswordBytes)
	}
	if !utf8.ValidString(password) {
		return errors.New("password must be valid UTF-8")
	}
	if utf8.RuneCountInString(password) < MinPasswordRunes {
		return fmt.Errorf("password must have at least %d characters", MinPasswordRunes)
	}
	if u := strings.ToLower(username); u != "" && strings.Contains(strings.ToLower(password), u) {
		return errors.New("password must not contain the username")
	}
	first, _ := utf8.DecodeRuneInString(password)
	if strings.Count(password, string(first)) == utf8.RuneCountInString(password) {
		return errors.New("password must not be a single repeated character")
	}
	return nil
}
