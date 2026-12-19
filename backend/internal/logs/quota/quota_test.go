package quota

import (
	"errors"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGlobalAndUserLimits(t *testing.T) {
	m := New(Limits{MaxCalls: 3, MaxTokens: 1000, UserCalls: 2, UserTokens: 600})
	a1, err := m.Reserve("a", 300)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reserve("a", 400); err == nil { // user tokens 300+400 > 600
		t.Fatal("user token limit")
	} else if qe := new(*Error); !errors.As(err, qe) || (*qe).Scope != "user" || (*qe).Resource != "tokens" {
		t.Fatalf("%v", err)
	}
	if _, err := m.Reserve("a", 100); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reserve("a", 1); err == nil { // user calls 3 > 2
		t.Fatal("user call limit")
	}
	if _, err := m.Reserve("b", 600); err != nil { // global calls now 3
		t.Fatal(err)
	}
	if _, err := m.Reserve("c", 1); err == nil {
		t.Fatal("global call limit")
	}
	a1.Release()
	if _, err := m.Reserve("c", 1); err != nil {
		t.Fatal("released call must be reusable:", err)
	}
	if _, err := m.Reserve("x", -1); !errors.Is(err, ErrInvalid) {
		t.Fatal("negative size")
	}
}

func TestCommitClampsAndIsIdempotent(t *testing.T) {
	m := New(Limits{MaxCalls: 10, MaxTokens: 1000})
	r, _ := m.Reserve("a", 500)
	r.Commit(9999) // clamped to the reservation
	r.Commit(0)    // ignored
	r.Release()    // ignored
	if s := m.Stats(); s.Tokens != 500 || s.Calls != 1 {
		t.Fatalf("%+v", s)
	}
	r2, _ := m.Reserve("a", 400)
	r2.Commit(100) // returns 300 unused tokens, call still counted
	if s := m.Stats(); s.Tokens != 600 || s.Calls != 2 {
		t.Fatalf("%+v", s)
	}
	r3, _ := m.Reserve("a", 400)
	r3.Release()
	if s := m.Stats(); s.Tokens != 600 || s.Calls != 2 {
		t.Fatalf("%+v", s)
	}
}

func TestWindowResetAndStaleReservations(t *testing.T) {
	now := time.Unix(1000, 0)
	m := New(Limits{MaxCalls: 1, Window: time.Minute, Now: func() time.Time { return now }})
	r, _ := m.Reserve("a", 10)
	_, err := m.Reserve("a", 10)
	var qe *Error
	if !errors.As(err, &qe) || qe.RetryAfter <= 0 || qe.RetryAfter > time.Minute {
		t.Fatalf("%v", err)
	}
	now = now.Add(61 * time.Second)
	r2, err := m.Reserve("a", 10)
	if err != nil {
		t.Fatal("new window must have fresh budget:", err)
	}
	r.Release() // stale: must NOT refund the new window's usage
	if s := m.Stats(); s.Calls != 1 {
		t.Fatalf("stale release corrupted accounting: %+v", s)
	}
	r2.Commit(5)
}

func TestUserMapIsBounded(t *testing.T) {
	m := New(Limits{MaxUsers: 5, UserCalls: 1000})
	for i := 0; i < 1000; i++ {
		if _, err := m.Reserve(string(rune('A'+i%26))+string(rune('a'+i/26%26)), 1); err != nil {
			t.Fatal(err)
		}
	}
	if s := m.Stats(); s.Users > 6 {
		t.Fatalf("tracked users %d exceeds cap", s.Users)
	}
}

// Many goroutines race for a small budget: exactly the budget is granted, never more.
func TestConcurrentReservationsNeverExceedBudget(t *testing.T) {
	const budget = 100
	m := New(Limits{MaxCalls: budget, MaxTokens: budget * 10, UserCalls: 40})
	var ok int64
	var wg sync.WaitGroup
	for i := 0; i < 2000; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			user := string(rune('a' + i%5)) // 5 users x 40 = 200 > global 100
			if _, err := m.Reserve(user, 10); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != budget {
		t.Fatalf("granted %d, want exactly %d", ok, budget)
	}
	if s := m.Stats(); s.Calls != budget || s.Tokens != budget*10 {
		t.Fatalf("%+v", s)
	}
}

// Mixed commit/release traffic: the invariant used <= limit holds at every observation.
func TestConcurrentChurnKeepsInvariant(t *testing.T) {
	const maxTok = 5000
	m := New(Limits{MaxCalls: 300, MaxTokens: maxTok})
	stop := make(chan struct{})
	var bad int64
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				if s := m.Stats(); s.Calls > 300 || s.Tokens > maxTok || s.Calls < 0 || s.Tokens < 0 {
					atomic.AddInt64(&bad, 1)
				}
			}
		}
	}()
	var wg sync.WaitGroup
	var committed int64
	for g := 0; g < 50; g++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(seed))
			for i := 0; i < 200; i++ {
				r, err := m.Reserve("u", int64(10+rng.Intn(40)))
				if err != nil {
					continue
				}
				switch rng.Intn(3) {
				case 0:
					r.Release()
				case 1:
					r.Commit(int64(rng.Intn(60)))
					atomic.AddInt64(&committed, 1)
				default:
					r.Commit(r.Tokens())
					atomic.AddInt64(&committed, 1)
				}
			}
		}(int64(g))
	}
	wg.Wait()
	close(stop)
	if bad != 0 {
		t.Fatalf("invariant violated %d times", bad)
	}
	if s := m.Stats(); s.Calls != committed || s.Tokens > maxTok {
		t.Fatalf("calls %d vs committed %d, %+v", s.Calls, committed, s)
	}
}
