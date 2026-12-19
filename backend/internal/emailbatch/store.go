package emailbatch

import (
	"context"
	"sync"
	"time"

	"securityplatform/internal/emailbatch/model"
)

// Meta is the ownership/classification metadata ABAC decides on. It never
// contains email content.
type Meta struct {
	OwnerID     string
	Department  string
	Sensitivity string
	AIEgress    string // "allowed" | "none"
	FileCount   int
}

// Batch is an append-only event log with replay: a client that connects late
// or reconnects with Last-Event-ID gets everything it missed, in order.
// (Ported from phishing_v2's api.Batch, plus ownership metadata.)
type Batch struct {
	ID      string
	Meta    Meta
	created time.Time

	mu     sync.Mutex
	cond   *sync.Cond
	events []model.Event
	closed bool
}

func newBatch(id string, meta Meta, now time.Time) *Batch {
	b := &Batch{ID: id, Meta: meta, created: now}
	b.cond = sync.NewCond(&b.mu)
	return b
}

// Publish is safe for concurrent callers (pipeline workers).
func (b *Batch) Publish(e model.Event) {
	b.mu.Lock()
	e.Seq = len(b.events)
	b.events = append(b.events, e)
	if e.Type == "batch_done" {
		b.closed = true
	}
	b.mu.Unlock()
	b.cond.Broadcast()
}

// Next blocks until event number `from` exists, the batch is finished, or ctx
// ends. ok=false means there is nothing more to send.
func (b *Batch) Next(ctx context.Context, from int) (ev model.Event, ok bool) {
	stop := context.AfterFunc(ctx, func() {
		b.mu.Lock()
		b.mu.Unlock()
		b.cond.Broadcast()
	})
	defer stop()

	b.mu.Lock()
	defer b.mu.Unlock()
	for from >= len(b.events) {
		if b.closed || ctx.Err() != nil {
			return model.Event{}, false
		}
		b.cond.Wait()
	}
	return b.events[from], true
}

// Snapshot returns a copy of the events so far and whether the batch is done.
func (b *Batch) Snapshot() ([]model.Event, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]model.Event(nil), b.events...), b.closed
}

// Store keeps batches in memory only, bounded by count and TTL. Batches hold
// verdicts and display summaries, never raw email bytes. Eviction is lazy
// (on Add/Get) so the store owns no background goroutine.
type Store struct {
	mu    sync.Mutex
	m     map[string]*Batch
	order []string // insertion order, oldest first
	max   int
	ttl   time.Duration
	now   func() time.Time
}

func NewStore(max int, ttl time.Duration) *Store {
	if max < 1 {
		max = 64
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &Store{m: map[string]*Batch{}, max: max, ttl: ttl, now: time.Now}
}

func (s *Store) Add(b *Batch) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictLocked()
	if _, exists := s.m[b.ID]; !exists {
		s.order = append(s.order, b.ID)
	}
	s.m[b.ID] = b
	for len(s.m) > s.max && len(s.order) > 0 {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.m, oldest)
	}
}

func (s *Store) Get(id string) (*Batch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[id]
	if !ok {
		return nil, false
	}
	if s.now().Sub(b.created) > s.ttl {
		delete(s.m, id)
		return nil, false
	}
	return b, true
}

// MetaOf returns metadata only, for authorization; it never touches results.
func (s *Store) MetaOf(id string) (Meta, bool) {
	b, ok := s.Get(id)
	if !ok {
		return Meta{}, false
	}
	return b.Meta, true
}

func (s *Store) Len() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.m) }

func (s *Store) evictLocked() {
	now := s.now()
	kept := s.order[:0]
	for _, id := range s.order {
		if b, ok := s.m[id]; ok && now.Sub(b.created) <= s.ttl {
			kept = append(kept, id)
		} else {
			delete(s.m, id)
		}
	}
	s.order = kept
}
