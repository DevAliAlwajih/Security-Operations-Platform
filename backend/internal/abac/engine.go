package abac

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one audit record. It holds identifiers and policy ids only: never content, never attribute values.
type Event struct {
	Time          time.Time `json:"time"`
	PolicyVersion string    `json:"policy_version"`
	Subject       string    `json:"subject"`
	Action        string    `json:"action"`
	ResourceType  string    `json:"resource_type"`
	ResourceID    string    `json:"resource_id"`
	Allowed       bool      `json:"allowed"`
	Reason        string    `json:"reason"`
	Permits       []string  `json:"permits,omitempty"`
	Forbids       []string  `json:"forbids,omitempty"`
	Errors        int       `json:"errors,omitempty"`
}

// Sink receives audit events. Implementations must be safe for concurrent use.
type Sink interface{ Record(Event) }

// Engine evaluates requests against the currently loaded policy set. The set is swapped atomically,
// so a reload never blocks or tears an in-flight decision.
type Engine struct {
	cur           atomic.Pointer[compiled]
	version       atomic.Pointer[string]
	sink          Sink
	auditFailures atomic.Int64
	// Now can be replaced in tests.
	Now func() time.Time
}

// New creates an engine with no policies loaded (everything is denied) and an optional audit sink.
func New(sink Sink) *Engine { return &Engine{sink: sink, Now: time.Now} }

// Load validates and installs a policy set. On error the previous set stays active.
func (e *Engine) Load(ps *PolicySet) error {
	c, err := compile(ps)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(ps)
	e.install(c, b)
	return nil
}

// LoadJSON parses, validates and installs a JSON policy set. On error the previous set stays active.
func (e *Engine) LoadJSON(data []byte) error {
	ps, err := ParsePolicySet(data)
	if err != nil {
		return err
	}
	c, err := compile(ps)
	if err != nil {
		return err
	}
	e.install(c, data)
	return nil
}

func (e *Engine) install(c *compiled, raw []byte) {
	sum := sha256.Sum256(raw)
	v := hex.EncodeToString(sum[:6])
	e.version.Store(&v)
	e.cur.Store(c)
}

// Version is a short fingerprint of the loaded policy set ("" if none).
func (e *Engine) Version() string {
	if v := e.version.Load(); v != nil {
		return *v
	}
	return ""
}

// PolicyCount is the number of loaded policies.
func (e *Engine) PolicyCount() int {
	if c := e.cur.Load(); c != nil {
		return c.count
	}
	return 0
}

// AuditFailures counts audit sink panics. A failing sink never changes a decision.
func (e *Engine) AuditFailures() int64 { return e.auditFailures.Load() }

// Decide answers one authorization question and records it.
func (e *Engine) Decide(r Request) Decision {
	c := e.cur.Load()
	d := c.decide(r)
	e.record(r, d)
	return d
}

func (e *Engine) record(r Request, d Decision) {
	if e.sink == nil {
		return
	}
	str := func(m Attrs, k string) string { s, _ := m[k].(string); return truncate(s) }
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	ev := Event{
		Time: now(), PolicyVersion: e.Version(),
		Subject: str(r.Subject, "id"), Action: truncate(r.Action),
		ResourceType: str(r.Resource, "type"), ResourceID: str(r.Resource, "id"),
		Allowed: d.Allowed, Reason: d.Reason, Permits: d.Permits, Forbids: d.Forbids, Errors: len(d.Errors),
	}
	defer func() {
		if recover() != nil {
			e.auditFailures.Add(1)
		}
	}()
	e.sink.Record(ev)
}

// MemorySink keeps events in memory (tests, small deployments).
type MemorySink struct {
	mu     sync.Mutex
	events []Event
}

func (m *MemorySink) Record(ev Event) {
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
}

// Events returns a copy of the recorded events.
func (m *MemorySink) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}

// JSONLSink writes one JSON object per line.
type JSONLSink struct {
	mu     sync.Mutex
	w      io.Writer
	errors atomic.Int64
}

func NewJSONLSink(w io.Writer) *JSONLSink { return &JSONLSink{w: w} }

func (s *JSONLSink) Record(ev Event) {
	b, err := json.Marshal(ev)
	if err == nil {
		b = append(b, '\n')
		s.mu.Lock()
		_, err = s.w.Write(b)
		s.mu.Unlock()
	}
	if err != nil {
		s.errors.Add(1)
	}
}

// Errors counts failed writes.
func (s *JSONLSink) Errors() int64 { return s.errors.Load() }
