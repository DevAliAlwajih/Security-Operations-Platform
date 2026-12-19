// Package pipeline runs a batch of .eml files through parse -> analyze with a
// bounded worker pool, emitting one event per state change so results can be
// streamed the moment each file finishes (not when the whole batch ends).
//
// Fault isolation rules:
//   - every file gets its own deadline (FileTimeout);
//   - a panic or error in one file becomes that file's "error" event only;
//   - an analyzer that ignores ctx cannot hold a worker hostage: we stop
//     waiting at the deadline and let that goroutine finish in the background.
package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"securityplatform/internal/emailbatch/emlparse"
	"securityplatform/internal/emailbatch/model"
)

type File struct {
	Name string
	Data []byte
}

type Config struct {
	Workers     int
	FileTimeout time.Duration
	Limits      emlparse.Limits
}

func (c *Config) defaults() {
	if c.Workers <= 0 {
		c.Workers = 4
	}
	if c.FileTimeout <= 0 {
		c.FileTimeout = 30 * time.Second
	}
	if c.Limits.MaxBytes == 0 {
		c.Limits = emlparse.DefaultLimits
	}
}

type Pipeline struct {
	cfg      Config
	analyzer model.Analyzer
}

func New(cfg Config, a model.Analyzer) *Pipeline {
	cfg.defaults()
	return &Pipeline{cfg: cfg, analyzer: a}
}

// Run blocks until every file has produced a terminal event, then emits
// batch_done. emit may be called from several goroutines; callers must make
// it safe (the API layer serialises through Batch.Publish).
func (p *Pipeline) Run(ctx context.Context, files []File, emit func(model.Event)) {
	start := time.Now()
	emit(model.Event{Type: "batch_started", Total: len(files), At: start})

	jobs := make(chan int)
	var wg sync.WaitGroup
	var done, errored atomic.Int64

	for w := 0; w < p.cfg.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				ev := p.processOne(ctx, i, files[i], emit)
				if ev.Status == model.StatusError {
					errored.Add(1)
				} else {
					done.Add(1)
				}
				emit(ev)
			}
		}()
	}

feed:
	for i := range files {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed // client left: stop scheduling new work
		}
	}
	close(jobs)
	wg.Wait()

	emit(model.Event{
		Type: "batch_done", Total: len(files), At: time.Now(),
		Counts:  &model.Counts{Done: int(done.Load()), Errored: int(errored.Load())},
		Elapsed: time.Since(start).Milliseconds(),
	})
}

func (p *Pipeline) processOne(parent context.Context, i int, f File, emit func(model.Event)) (ev model.Event) {
	t0 := time.Now()
	emit(model.Event{Type: "file_started", Index: i, Filename: f.Name, Status: model.StatusRunning, At: t0})

	ev = model.Event{Type: "file_result", Index: i, Filename: f.Name}
	defer func() {
		if r := recover(); r != nil { // parser/analyzer bug must not kill the batch
			ev.Status, ev.Error, ev.Verdict = model.StatusError, fmt.Sprintf("internal error: %v", r), nil
		}
		ev.At = time.Now()
		ev.Elapsed = time.Since(t0).Milliseconds()
	}()

	em, err := emlparse.Parse(bytes.NewReader(f.Data), p.cfg.Limits)
	if err != nil {
		ev.Status, ev.Error = model.StatusError, userMessage(err)
		return ev
	}
	ev.Summary = summarize(em)

	ctx, cancel := context.WithTimeout(parent, p.cfg.FileTimeout)
	defer cancel()

	type res struct {
		v   model.Verdict
		err error
	}
	ch := make(chan res, 1) // buffered: a late analyzer never blocks forever
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- res{err: fmt.Errorf("analyzer panic: %v", r)}
			}
		}()
		v, err := p.analyzer.Analyze(ctx, em)
		ch <- res{v, err}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			ev.Status, ev.Error = model.StatusError, "analysis failed: "+r.err.Error()
			return ev
		}
		ev.Status, ev.Verdict = model.StatusDone, &r.v
	case <-ctx.Done():
		ev.Status = model.StatusError
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			ev.Error = "analysis timed out"
		} else {
			ev.Error = "cancelled"
		}
	}
	return ev
}

func userMessage(err error) string {
	switch {
	case errors.Is(err, emlparse.ErrTooLarge):
		return "file too large"
	case errors.Is(err, emlparse.ErrNotEmail):
		return "not a valid .eml message"
	}
	return "could not read file"
}

func summarize(e *emlparse.Email) *model.Summary {
	s := &model.Summary{
		From: e.FromAddr, ReplyTo: e.ReplyToAddr, Subject: e.Subject,
		SPF: e.Auth.SPF, DKIM: e.Auth.DKIM, DMARC: e.Auth.DMARC,
		LinkCount: len(e.Links), Attachments: len(e.Attachments),
	}
	for _, l := range e.Links {
		if l.Mismatch {
			s.Mismatches++
		}
	}
	return s
}
