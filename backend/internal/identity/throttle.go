package identity

import (
	"sync"
	"time"
)

// Throttle limits repeated failures per key (for example "user:alice" and "ip:10.0.0.5"). After Max failures within
// Window the key is locked for Lock. It is safe for concurrent use and bounded in memory: when full, the oldest
// entry is evicted. Locking a username lets an attacker lock that user out for Lock; that is the accepted trade-off.
type Throttle struct {
	Max    int
	Window time.Duration
	Lock   time.Duration
	Now    func() time.Time

	mu      sync.Mutex
	m       map[string]*tentry
	maxKeys int
}

type tentry struct {
	count       int
	first       time.Time
	lockedUntil time.Time
}

// NewThrottle returns a throttle with the given limits and at most maxKeys tracked keys.
func NewThrottle(max int, window, lock time.Duration, maxKeys int) *Throttle {
	if maxKeys < 1 {
		maxKeys = 10000
	}
	return &Throttle{Max: max, Window: window, Lock: lock, Now: time.Now, m: map[string]*tentry{}, maxKeys: maxKeys}
}

// Allow reports whether the key may attempt now; if not, retryAfter says how long to wait.
func (t *Throttle) Allow(key string) (ok bool, retryAfter time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.m[key]
	if e == nil {
		return true, 0
	}
	now := t.Now()
	if now.Before(e.lockedUntil) {
		return false, e.lockedUntil.Sub(now)
	}
	return true, 0
}

// Fail records a failure.
func (t *Throttle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.Now()
	e := t.m[key]
	if e == nil || now.Sub(e.first) > t.Window || (!e.lockedUntil.IsZero() && !now.Before(e.lockedUntil)) {
		if e == nil {
			t.evictLocked(now)
		}
		e = &tentry{first: now}
		t.m[key] = e
	}
	e.count++
	if e.count >= t.Max {
		e.lockedUntil = now.Add(t.Lock)
	}
}

// Reset forgets a key (after a successful login).
func (t *Throttle) Reset(key string) {
	t.mu.Lock()
	delete(t.m, key)
	t.mu.Unlock()
}

// Len is the number of tracked keys.
func (t *Throttle) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

func (t *Throttle) evictLocked(now time.Time) {
	if len(t.m) < t.maxKeys {
		return
	}
	var oldestKey string
	var oldest time.Time
	for k, e := range t.m {
		expired := now.Sub(e.first) > t.Window && !now.Before(e.lockedUntil)
		if expired {
			delete(t.m, k)
			continue
		}
		if oldestKey == "" || e.first.Before(oldest) {
			oldestKey, oldest = k, e.first
		}
	}
	if len(t.m) >= t.maxKeys && oldestKey != "" {
		delete(t.m, oldestKey)
	}
}
