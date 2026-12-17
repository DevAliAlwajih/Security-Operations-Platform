// Package session implements server-side sessions: random opaque ids, stored only as SHA-256 hashes, with idle
// and absolute expiry, per-user and global caps, and instant revocation. Standard library only.
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// Status of a session id when it is presented.
type Status string

const (
	StatusActive  Status = "active"
	StatusExpired Status = "expired" // unknown, revoked, idle-timed-out or past its absolute lifetime
)

// Session is the server-side state behind one cookie.
type Session struct {
	UserID      string
	AttrVersion int // the user's AttrVersion when the session was created
	Created     time.Time
	LastSeen    time.Time
	Expires     time.Time // absolute end of life; never extended
	CSRF        string    // per-session anti-CSRF token
}

type entry struct {
	key [32]byte
	s   Session
}

// Manager is safe for concurrent use.
type Manager struct {
	Idle       time.Duration
	Absolute   time.Duration
	MaxPerUser int
	MaxTotal   int
	Now        func() time.Time

	mu        sync.Mutex
	byHash    map[[32]byte]*entry
	byUser    map[string]map[[32]byte]struct{}
	lastSweep time.Time
}

// New returns a manager. Typical values: idle 30m, absolute 8h, 5 sessions per user, 10000 in total.
func New(idle, absolute time.Duration, maxPerUser, maxTotal int) *Manager {
	if maxPerUser < 1 {
		maxPerUser = 5
	}
	if maxTotal < 1 {
		maxTotal = 10000
	}
	return &Manager{
		Idle: idle, Absolute: absolute, MaxPerUser: maxPerUser, MaxTotal: maxTotal, Now: time.Now,
		byHash: map[[32]byte]*entry{}, byUser: map[string]map[[32]byte]struct{}{},
	}
}

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashID(id string) [32]byte { return sha256.Sum256([]byte(id)) }

// Create starts a session for userID and returns the secret id (to be sent in a cookie, never stored) and the session.
func (m *Manager) Create(userID string, attrVersion int) (string, Session, error) {
	if userID == "" {
		return "", Session{}, errors.New("empty user id")
	}
	id, err := randToken()
	if err != nil {
		return "", Session{}, err
	}
	csrf, err := randToken()
	if err != nil {
		return "", Session{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now()
	if now.Sub(m.lastSweep) > time.Minute {
		m.sweepLocked(now)
	}
	for len(m.byUser[userID]) >= m.MaxPerUser {
		m.evictOldestLocked(m.byUser[userID])
	}
	if len(m.byHash) >= m.MaxTotal {
		m.sweepLocked(now)
		for len(m.byHash) >= m.MaxTotal {
			all := make(map[[32]byte]struct{}, len(m.byHash))
			for k := range m.byHash {
				all[k] = struct{}{}
			}
			m.evictOldestLocked(all)
		}
	}
	e := &entry{key: hashID(id), s: Session{UserID: userID, AttrVersion: attrVersion, Created: now, LastSeen: now, Expires: now.Add(m.Absolute), CSRF: csrf}}
	m.byHash[e.key] = e
	if m.byUser[userID] == nil {
		m.byUser[userID] = map[[32]byte]struct{}{}
	}
	m.byUser[userID][e.key] = struct{}{}
	return id, e.s, nil
}

// Validate checks a presented id. An active session has its idle timer renewed (its absolute end is never moved).
func (m *Manager) Validate(id string) (Session, Status) {
	if id == "" || len(id) > 64 {
		return Session{}, StatusExpired
	}
	k := hashID(id)
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.byHash[k]
	if e == nil {
		return Session{}, StatusExpired
	}
	now := m.Now()
	if !now.Before(e.s.Expires) || now.Sub(e.s.LastSeen) > m.Idle {
		m.removeLocked(k)
		return Session{}, StatusExpired
	}
	e.s.LastSeen = now
	return e.s, StatusActive
}

// Revoke ends the session with this id, if it exists.
func (m *Manager) Revoke(id string) {
	if id == "" || len(id) > 64 {
		return
	}
	m.mu.Lock()
	m.removeLocked(hashID(id))
	m.mu.Unlock()
}

// RevokeUser ends every session of a user and returns how many there were.
func (m *Manager) RevokeUser(userID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := m.byUser[userID]
	n := len(keys)
	for k := range keys {
		delete(m.byHash, k)
	}
	delete(m.byUser, userID)
	return n
}

// Len is the number of stored sessions (including expired ones not yet swept).
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byHash)
}

func (m *Manager) removeLocked(k [32]byte) {
	e := m.byHash[k]
	if e == nil {
		return
	}
	delete(m.byHash, k)
	if set := m.byUser[e.s.UserID]; set != nil {
		delete(set, k)
		if len(set) == 0 {
			delete(m.byUser, e.s.UserID)
		}
	}
}

func (m *Manager) sweepLocked(now time.Time) {
	m.lastSweep = now
	for k, e := range m.byHash {
		if !now.Before(e.s.Expires) || now.Sub(e.s.LastSeen) > m.Idle {
			m.removeLocked(k)
		}
	}
}

func (m *Manager) evictOldestLocked(set map[[32]byte]struct{}) {
	var oldest [32]byte
	var oldestAt time.Time
	found := false
	for k := range set {
		e := m.byHash[k]
		if e == nil {
			delete(set, k)
			continue
		}
		if !found || e.s.Created.Before(oldestAt) {
			oldest, oldestAt, found = k, e.s.Created, true
		}
	}
	if found {
		m.removeLocked(oldest)
	}
}
