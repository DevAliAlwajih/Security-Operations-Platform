// Package logs is the log-investigation module: ownership-aware dataset store and HTTP handlers that sit
// behind the ABAC-protected router. Raw log content never leaves this process: the AI translator sees only a
// masked question.
package logs

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"sort"
	"sync"
	"time"

	"securityplatform/internal/logs/ingest"
)

// Meta is the ownership and classification metadata ABAC policies decide on. It never contains log content.
type Meta struct {
	Owner       string // user id of the uploader
	Department  string
	Sensitivity string // public | internal | confidential | restricted
	Name        string
}

// Dataset is one loaded file: raw bytes (for exact line retrieval), line offsets and parsed records.
type Dataset struct {
	ID      string
	Meta    Meta
	Raw     []byte
	starts  []int
	Parse   *ingest.Result
	Loaded  time.Time
	lastUse uint64 // logical clock value of the last use (never ties, unlike wall-clock time)
}

func lineStarts(b []byte) []int {
	if len(b) == 0 {
		return nil
	}
	s := []int{0}
	for off := 0; ; {
		i := bytes.IndexByte(b[off:], '\n')
		if i < 0 {
			break
		}
		off += i + 1
		if off < len(b) {
			s = append(s, off)
		}
	}
	return s
}

// MaxRawLineView bounds how much of one raw line is returned to the browser.
const MaxRawLineView = 4096

// RawLine returns physical line n (1-based) without its line ending, truncated for display.
func (d *Dataset) RawLine(n int) (string, bool, bool) {
	if n < 1 || n > len(d.starts) {
		return "", false, false
	}
	start := d.starts[n-1]
	end := len(d.Raw)
	if n < len(d.starts) {
		end = d.starts[n]
	}
	line := bytes.TrimRight(d.Raw[start:end], "\r\n")
	truncated := false
	if len(line) > MaxRawLineView {
		line, truncated = line[:MaxRawLineView], true
	}
	return string(line), truncated, true
}

// Store keeps a few datasets in memory (bounded, least-recently-used eviction).
type Store struct {
	mu       sync.Mutex
	max      int
	maxBytes int64
	bytes    int64
	clock    uint64
	m        map[string]*Dataset
}

// NewStore creates a store holding at most max datasets and 1 GiB of raw data.
func NewStore(max int) *Store { return NewStoreBytes(max, 1<<30) }

// NewStoreBytes also caps the total raw bytes kept in memory.
func NewStoreBytes(max int, maxBytes int64) *Store {
	if max < 1 {
		max = 4
	}
	if maxBytes < 1 {
		maxBytes = 1 << 30
	}
	return &Store{max: max, maxBytes: maxBytes, m: map[string]*Dataset{}}
}

// Add stores a dataset and returns it with a fresh unguessable ID.
func (s *Store) Add(raw []byte, res *ingest.Result, meta Meta) *Dataset {
	var id [12]byte
	_, _ = rand.Read(id[:])
	d := &Dataset{ID: hex.EncodeToString(id[:]), Meta: meta, Raw: raw, starts: lineStarts(raw), Parse: res, Loaded: time.Now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clock++
	d.lastUse = s.clock
	for len(s.m) > 0 && (len(s.m) >= s.max || s.bytes+int64(len(raw)) > s.maxBytes) {
		var oldest *Dataset
		for _, x := range s.m {
			if oldest == nil || x.lastUse < oldest.lastUse {
				oldest = x
			}
		}
		delete(s.m, oldest.ID)
		s.bytes -= int64(len(oldest.Raw))
	}
	s.m[d.ID] = d
	s.bytes += int64(len(raw))
	return d
}

// Get returns a dataset and marks it used.
func (s *Store) Get(id string) (*Dataset, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.m[id]
	if ok {
		s.clock++
		d.lastUse = s.clock
	}
	return d, ok
}

// MetaOf returns only the metadata (what authorization needs) without touching content or recency.
func (s *Store) MetaOf(id string) (Meta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.m[id]
	if !ok {
		return Meta{}, false
	}
	return d.Meta, true
}

// Summary is a listing row.
type Summary struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Department  string    `json:"department"`
	Sensitivity string    `json:"sensitivity"`
	Records     int       `json:"records"`
	Malformed   int       `json:"malformed"`
	Loaded      time.Time `json:"loaded"`
}

// ListByOwner returns the datasets uploaded by one user, newest first.
func (s *Store) ListByOwner(owner string) []Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Summary{}
	for _, d := range s.m {
		if d.Meta.Owner != owner {
			continue
		}
		sm := Summary{ID: d.ID, Name: d.Meta.Name, Department: d.Meta.Department, Sensitivity: d.Meta.Sensitivity, Loaded: d.Loaded}
		if d.Parse != nil {
			sm.Records, sm.Malformed = len(d.Parse.Records), d.Parse.MalformedN
		}
		out = append(out, sm)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Loaded.After(out[j].Loaded) })
	return out
}
