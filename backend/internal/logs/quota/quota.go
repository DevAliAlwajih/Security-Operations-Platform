// Package quota enforces a hard, shared AI call/token budget across concurrent users.
//
// Every AI call must first Reserve its worst-case cost (all under one mutex, so check-and-take is a
// single atomic step and the limit can never be exceeded, however many requests race). The caller
// then either Commits the actual usage (never more than reserved) or Releases the reservation when
// the request provably never reached the provider.
package quota

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Limits configure the budget. Zero values mean "unlimited" for that dimension.
type Limits struct {
	MaxCalls      int64         // global calls per window
	MaxTokens     int64         // global tokens per window
	UserCalls     int64         // per-user calls per window
	UserTokens    int64         // per-user tokens per window
	Window        time.Duration // budget resets every Window (0 = never)
	MaxUsers      int           // tracked users cap; extra users share one bucket (default 10000)
	Now           func() time.Time
	overflowLabel string
}

// Error is returned when a reservation is refused.
type Error struct {
	Scope      string // "global" or "user"
	Resource   string // "calls" or "tokens"
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s %s quota exhausted", e.Scope, e.Resource)
}

// ErrInvalid is returned for nonsensical reservations.
var ErrInvalid = errors.New("quota: invalid reservation size")

type usage struct{ calls, tokens int64 }

// Manager is safe for concurrent use.
type Manager struct {
	mu       sync.Mutex
	lim      Limits
	global   usage
	users    map[string]*usage
	epoch    uint64
	windowTo time.Time
}

// New creates a Manager.
func New(l Limits) *Manager {
	if l.Now == nil {
		l.Now = time.Now
	}
	if l.MaxUsers <= 0 {
		l.MaxUsers = 10000
	}
	l.overflowLabel = "\x00overflow"
	m := &Manager{lim: l, users: map[string]*usage{}}
	if l.Window > 0 {
		m.windowTo = l.Now().Add(l.Window)
	}
	return m
}

// Reservation is one in-flight claim on the budget.
type Reservation struct {
	m      *Manager
	user   string
	tokens int64
	epoch  uint64
	done   bool // guarded by m.mu
}

// rollLocked resets the budget if the window elapsed. Caller holds m.mu.
func (m *Manager) rollLocked() {
	if m.lim.Window <= 0 {
		return
	}
	if now := m.lim.Now(); !now.Before(m.windowTo) {
		m.global = usage{}
		m.users = map[string]*usage{}
		m.epoch++
		m.windowTo = now.Add(m.lim.Window)
	}
}

func (m *Manager) retryLocked() time.Duration {
	if m.lim.Window <= 0 {
		return 0
	}
	return m.lim.Now().Sub(m.windowTo) * -1
}

func (m *Manager) userLocked(user string) (string, *usage) {
	if u, ok := m.users[user]; ok {
		return user, u
	}
	if len(m.users) >= m.lim.MaxUsers {
		user = m.lim.overflowLabel
		if u, ok := m.users[user]; ok {
			return user, u
		}
	}
	u := &usage{}
	m.users[user] = u
	return user, u
}

// Reserve atomically claims one call and `tokens` worst-case tokens for user.
func (m *Manager) Reserve(user string, tokens int64) (*Reservation, error) {
	if tokens < 0 {
		return nil, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollLocked()
	l := m.lim
	switch {
	case l.MaxCalls > 0 && m.global.calls+1 > l.MaxCalls:
		return nil, &Error{"global", "calls", m.retryLocked()}
	case l.MaxTokens > 0 && m.global.tokens+tokens > l.MaxTokens:
		return nil, &Error{"global", "tokens", m.retryLocked()}
	}
	key, u := m.userLocked(user)
	switch {
	case l.UserCalls > 0 && u.calls+1 > l.UserCalls:
		return nil, &Error{"user", "calls", m.retryLocked()}
	case l.UserTokens > 0 && u.tokens+tokens > l.UserTokens:
		return nil, &Error{"user", "tokens", m.retryLocked()}
	}
	m.global.calls++
	m.global.tokens += tokens
	u.calls++
	u.tokens += tokens
	return &Reservation{m: m, user: key, tokens: tokens, epoch: m.epoch}, nil
}

// Tokens is the amount reserved (use it as the provider's max token cap).
func (r *Reservation) Tokens() int64 { return r.tokens }

// Commit records actual usage. It is clamped to the reservation so the budget cannot be exceeded.
// Use the full reservation when a request was sent but its usage is unknown (e.g. timeout).
func (r *Reservation) Commit(actual int64) {
	if actual < 0 {
		actual = 0
	}
	if actual > r.tokens {
		actual = r.tokens
	}
	r.finish(r.tokens-actual, false)
}

// Release returns the whole reservation (call and tokens). Only for requests that never left the process.
func (r *Reservation) Release() { r.finish(r.tokens, true) }

func (r *Reservation) finish(giveTokens int64, giveCall bool) {
	m := r.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.done {
		return
	}
	r.done = true
	if r.epoch != m.epoch { // window rolled: this reservation was already wiped from the books
		return
	}
	u := m.users[r.user]
	m.global.tokens -= giveTokens
	if u != nil {
		u.tokens -= giveTokens
	}
	if giveCall {
		m.global.calls--
		if u != nil {
			u.calls--
		}
	}
}

// Limits returns the configured limits.
func (m *Manager) Limits() Limits { return m.lim }

// Stats is a consistent snapshot.
type Stats struct {
	Calls, Tokens int64
	Users         int
}

// Stats returns the current global usage.
func (m *Manager) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollLocked()
	return Stats{m.global.calls, m.global.tokens, len(m.users)}
}

// UserStats returns one user's usage.
func (m *Manager) UserStats(user string) Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollLocked()
	if u, ok := m.users[user]; ok {
		return Stats{u.calls, u.tokens, 1}
	}
	return Stats{}
}
