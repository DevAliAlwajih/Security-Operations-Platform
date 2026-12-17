package abac

import "sync"

// RingSink keeps the most recent events in memory (for an audit view in the UI).
type RingSink struct {
	mu   sync.Mutex
	buf  []Event
	next int
	full bool
}

// NewRingSink keeps at most capacity events (minimum 1).
func NewRingSink(capacity int) *RingSink {
	if capacity < 1 {
		capacity = 1
	}
	return &RingSink{buf: make([]Event, capacity)}
}

func (r *RingSink) Record(ev Event) {
	r.mu.Lock()
	r.buf[r.next] = ev
	r.next = (r.next + 1) % len(r.buf)
	if r.next == 0 {
		r.full = true
	}
	r.mu.Unlock()
}

// Recent returns up to n events, newest first.
func (r *RingSink) Recent(n int) []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	size := r.next
	if r.full {
		size = len(r.buf)
	}
	if n > size {
		n = size
	}
	out := make([]Event, 0, max(n, 0))
	for i := 1; i <= n; i++ {
		idx := (r.next - i + len(r.buf)) % len(r.buf)
		out = append(out, r.buf[idx])
	}
	return out
}

// MultiSink fans an event out to several sinks. A panicking sink does not stop the others.
type MultiSink []Sink

func (m MultiSink) Record(ev Event) {
	for _, s := range m {
		func() {
			defer func() { _ = recover() }()
			s.Record(ev)
		}()
	}
}
