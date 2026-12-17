package session

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newMgr(idle, abs time.Duration, perUser, total int) (*Manager, *clock) {
	c := &clock{t: time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)}
	m := New(idle, abs, perUser, total)
	m.Now = c.now
	return m, c
}

func TestCreateValidateAndIdsAreSecret(t *testing.T) {
	m, _ := newMgr(30*time.Minute, 8*time.Hour, 5, 100)
	id1, s1, err := m.Create("u1", 3)
	if err != nil {
		t.Fatal(err)
	}
	id2, s2, _ := m.Create("u1", 3)
	if id1 == id2 || s1.CSRF == s2.CSRF || s1.CSRF == id1 {
		t.Fatal("ids and csrf tokens must be unique and independent")
	}
	if len(id1) != 43 || len(s1.CSRF) != 43 {
		t.Fatalf("256-bit tokens expected, got %d/%d chars", len(id1), len(s1.CSRF))
	}
	got, st := m.Validate(id1)
	if st != StatusActive || got.UserID != "u1" || got.AttrVersion != 3 || got.CSRF != s1.CSRF {
		t.Fatalf("%+v %v", got, st)
	}
	// Only hashes are stored: the raw id must not be a key, and the stored key must be its SHA-256.
	m.mu.Lock()
	for k := range m.byHash {
		if strings.Contains(fmt.Sprintf("%x", k), id1) {
			t.Fatal("raw id stored")
		}
	}
	if _, ok := m.byHash[hashID(id1)]; !ok || len(m.byHash) != 2 {
		t.Fatal("entries must be keyed by the hash of the id")
	}
	m.mu.Unlock()
}

func TestIdleAndAbsoluteExpiry(t *testing.T) {
	m, c := newMgr(30*time.Minute, 2*time.Hour, 5, 100)
	id, _, _ := m.Create("u1", 0)
	c.advance(29 * time.Minute)
	if _, st := m.Validate(id); st != StatusActive {
		t.Fatal("within idle time")
	}
	c.advance(29 * time.Minute) // activity renewed the idle timer
	if _, st := m.Validate(id); st != StatusActive {
		t.Fatal("sliding idle timer must renew on use")
	}
	c.advance(31 * time.Minute)
	if _, st := m.Validate(id); st != StatusExpired {
		t.Fatal("idle timeout")
	}
	if m.Len() != 0 {
		t.Fatal("an expired session must be removed")
	}
	// Absolute lifetime: continuous activity cannot extend it, and the boundary instant is already expired.
	id, s, _ := m.Create("u1", 0)
	for m.Now().Add(20 * time.Minute).Before(s.Expires) {
		c.advance(20 * time.Minute)
		if _, st := m.Validate(id); st != StatusActive {
			t.Fatalf("must stay active until the absolute end, at %v", m.Now())
		}
	}
	c.t = s.Expires
	if _, st := m.Validate(id); st != StatusExpired {
		t.Fatal("absolute lifetime must end the session even with activity")
	}
}

func TestGarbageIdsAreExpiredNotPanics(t *testing.T) {
	m, _ := newMgr(time.Hour, time.Hour, 5, 100)
	for _, id := range []string{"", "x", strings.Repeat("a", 65), strings.Repeat("a", 5000), "\x00\x00", "../../etc/passwd", "😀"} {
		if _, st := m.Validate(id); st != StatusExpired {
			t.Errorf("%q must be expired", id)
		}
		m.Revoke(id)
	}
	if _, _, err := m.Create("", 0); err == nil {
		t.Fatal("empty user id must be refused")
	}
}

func TestRevoke(t *testing.T) {
	m, _ := newMgr(time.Hour, time.Hour, 5, 100)
	a1, _, _ := m.Create("alice", 0)
	a2, _, _ := m.Create("alice", 0)
	b1, _, _ := m.Create("bob", 0)
	m.Revoke(a1)
	if _, st := m.Validate(a1); st != StatusExpired {
		t.Fatal("revoked session must be dead")
	}
	if _, st := m.Validate(a2); st != StatusActive {
		t.Fatal("revoking one session must not touch another")
	}
	if n := m.RevokeUser("alice"); n != 1 {
		t.Fatalf("revoked %d", n)
	}
	if _, st := m.Validate(a2); st != StatusExpired {
		t.Fatal("RevokeUser must end all sessions of the user")
	}
	if _, st := m.Validate(b1); st != StatusActive {
		t.Fatal("other users are unaffected")
	}
	if m.RevokeUser("nobody") != 0 {
		t.Fatal("unknown user")
	}
}

func TestPerUserAndTotalCaps(t *testing.T) {
	m, c := newMgr(time.Hour, 8*time.Hour, 3, 5)
	var ids []string
	for i := 0; i < 4; i++ {
		c.advance(time.Second)
		id, _, _ := m.Create("alice", 0)
		ids = append(ids, id)
	}
	if _, st := m.Validate(ids[0]); st != StatusExpired {
		t.Fatal("the oldest session must be evicted past the per-user cap")
	}
	for _, id := range ids[1:] {
		if _, st := m.Validate(id); st != StatusActive {
			t.Fatal("newer sessions must survive")
		}
	}
	for i := 0; i < 20; i++ {
		c.advance(time.Second)
		if _, _, err := m.Create(fmt.Sprintf("user%d", i), 0); err != nil {
			t.Fatal(err)
		}
		if m.Len() > 5 {
			t.Fatalf("global cap exceeded: %d", m.Len())
		}
	}
}

func TestSweepRemovesExpiredSessions(t *testing.T) {
	m, c := newMgr(time.Minute, time.Hour, 5, 100)
	for i := 0; i < 10; i++ {
		m.Create(fmt.Sprintf("u%d", i), 0)
	}
	c.advance(10 * time.Minute)
	m.Create("fresh", 0) // triggers a sweep
	if m.Len() != 1 {
		t.Fatalf("expired sessions must be swept, have %d", m.Len())
	}
}

func TestConcurrentUse(t *testing.T) {
	m := New(time.Hour, time.Hour, 5, 200)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			user := fmt.Sprintf("u%d", g%4)
			for i := 0; i < 200; i++ {
				id, _, err := m.Create(user, i)
				if err != nil {
					t.Error(err)
					return
				}
				m.Validate(id)
				if i%3 == 0 {
					m.Revoke(id)
				}
				if i%50 == 0 {
					m.RevokeUser(user)
				}
			}
		}(g)
	}
	wg.Wait()
	if m.Len() > 200 {
		t.Fatalf("cap exceeded: %d", m.Len())
	}
}

func TestAbsoluteLifetimeIsExactlyConfigured(t *testing.T) {
	m, _ := newMgr(30*time.Minute, 8*time.Hour, 5, 100)
	_, s, _ := m.Create("u1", 0)
	if got := s.Expires.Sub(s.Created); got != 8*time.Hour {
		t.Fatalf("absolute lifetime must equal the configured value, got %v", got)
	}
}
