package pipeline

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"securityplatform/internal/emailbatch/emlparse"
	"securityplatform/internal/emailbatch/model"
)

func eml(subject string) []byte {
	return []byte("From: a@b.example\r\nSubject: " + subject + "\r\n\r\nbody")
}

// behave maps the subject line to a behaviour so one analyzer can misbehave
// on chosen files only.
type behave struct{}

func (behave) Analyze(ctx context.Context, e *emlparse.Email) (model.Verdict, error) {
	switch e.Subject {
	case "hang": // ignores ctx on purpose: worst case
		time.Sleep(2 * time.Second)
	case "slow": // honours ctx
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return model.Verdict{}, ctx.Err()
		}
	case "fail":
		return model.Verdict{}, errors.New("upstream 500")
	case "panic":
		panic("boom")
	}
	return model.Verdict{Label: model.LabelNoSignsFound, Source: "test"}, nil
}

type collector struct {
	mu sync.Mutex
	ev []model.Event
}

func (c *collector) emit(e model.Event) { c.mu.Lock(); c.ev = append(c.ev, e); c.mu.Unlock() }

func results(c *collector) map[int]model.Event {
	m := map[int]model.Event{}
	for _, e := range c.ev {
		if e.Type == "file_result" {
			m[e.Index] = e
		}
	}
	return m
}

func TestBadFilesDoNotStallBatch(t *testing.T) {
	files := []File{
		{"hang.eml", eml("hang")}, {"slow.eml", eml("slow")}, {"fail.eml", eml("fail")},
		{"panic.eml", eml("panic")}, {"junk.eml", []byte{0, 1, 2}}, {"ok1.eml", eml("ok")}, {"ok2.eml", eml("ok")},
	}
	p := New(Config{Workers: 2, FileTimeout: 150 * time.Millisecond}, behave{})
	c := &collector{}

	start := time.Now()
	p.Run(context.Background(), files, c.emit)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("batch took %v; a bad file stalled it", d)
	}

	r := results(c)
	if len(r) != len(files) {
		t.Fatalf("want %d results, got %d", len(files), len(r))
	}
	for i, wantStatus := range []model.Status{
		model.StatusError, model.StatusError, model.StatusError, model.StatusError,
		model.StatusError, model.StatusDone, model.StatusDone,
	} {
		if r[i].Status != wantStatus {
			t.Errorf("file %d (%s): status %s err=%q", i, files[i].Name, r[i].Status, r[i].Error)
		}
	}
	if r[0].Error != "analysis timed out" {
		t.Errorf("hang: %q", r[0].Error)
	}
	last := c.ev[len(c.ev)-1]
	if last.Type != "batch_done" || last.Counts.Done != 2 || last.Counts.Errored != 5 {
		t.Fatalf("batch_done: %+v", last)
	}
}

// Results must be emitted as each file finishes, not at the end.
func TestStreamsIncrementally(t *testing.T) {
	files := []File{{"slow.eml", eml("slow")}, {"ok.eml", eml("ok")}}
	p := New(Config{Workers: 2, FileTimeout: 500 * time.Millisecond}, behave{})
	var mu sync.Mutex
	var order []string
	p.Run(context.Background(), files, func(e model.Event) {
		if e.Type == "file_result" {
			mu.Lock()
			order = append(order, e.Filename)
			mu.Unlock()
		}
	})
	if len(order) != 2 || order[0] != "ok.eml" {
		t.Fatalf("fast file should finish first, got %v", order)
	}
}

func TestCancelStopsScheduling(t *testing.T) {
	var files []File
	for i := 0; i < 20; i++ {
		files = append(files, File{fmt.Sprintf("f%d.eml", i), eml("slow")})
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := New(Config{Workers: 1, FileTimeout: time.Second}, behave{})
	c := &collector{}
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start := time.Now()
	p.Run(ctx, files, c.emit)
	if time.Since(start) > time.Second {
		t.Fatal("cancel did not stop the batch promptly")
	}
	if c.ev[len(c.ev)-1].Type != "batch_done" {
		t.Fatal("batch_done must always be emitted")
	}
}
