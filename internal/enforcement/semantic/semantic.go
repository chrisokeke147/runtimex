// Package semantic runs an optional, pluggable prompt-injection classifier
// asynchronously, outside the authorization path.
//
// Deterministic patterns catch known phrasings and miss paraphrases; a model
// catches more but is slow, costs money, and has its own error rate. RuntimeX
// therefore never waits for one while deciding. Content submitted to
// /v1/inspect is queued here; a positive result marks the session tainted, and
// later decisions read that mark (see internal/enforcement/taint).
//
// Consequences of that design, stated plainly:
//   - A classification that finishes after the agent has already acted cannot
//     affect that action. It protects what the session does next.
//   - A classifier outage, timeout, or full queue loses signal, never
//     availability: the deterministic detector still runs, and decisions still
//     happen.
//   - A classifier can only make RuntimeX stricter. It cannot allow anything.
package semantic

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/taint"
)

// ClassSemantic is the taint class a positive semantic result records.
const ClassSemantic = "injection.semantic"

// Result is a classifier's opinion on one text.
type Result struct {
	Injection bool
	Score     float64 // 0..1, the classifier's confidence
	Label     string  // optional, classifier-specific
}

// Classifier classifies text. Implementations live in internal/adapters.
type Classifier interface {
	Classify(ctx context.Context, text string) (Result, error)
}

// Marker records a finding (taint.Store satisfies it).
type Marker interface {
	Mark(tenant principal.TenantID, session, subject string, f taint.Finding)
}

// Job is one piece of content to classify.
type Job struct {
	Tenant  principal.TenantID
	Session string
	Subject string
	Source  string // URI of the content
	Text    string
}

// Options configures a Screener.
type Options struct {
	Workers   int           // default 4
	QueueSize int           // default 256; a full queue drops rather than blocks
	Timeout   time.Duration // per classification, default 5s
	Threshold float64       // minimum score to taint, default 0.8
	Logger    *slog.Logger
}

// Stats are the screener's counters.
type Stats struct {
	Submitted, Dropped, Classified, Flagged, Failed int64
}

// Screener classifies queued content with a worker pool.
type Screener struct {
	c      Classifier
	m      Marker
	opts   Options
	queue  chan Job
	wg     sync.WaitGroup
	closed atomic.Bool
	stats  struct{ submitted, dropped, classified, flagged, failed atomic.Int64 }
}

// New starts a Screener. Close it to stop the workers.
func New(c Classifier, m Marker, o Options) (*Screener, error) {
	if c == nil || m == nil {
		return nil, errors.New("semantic: a classifier and a marker are required")
	}
	if o.Workers <= 0 {
		o.Workers = 4
	}
	if o.QueueSize <= 0 {
		o.QueueSize = 256
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Threshold <= 0 || o.Threshold > 1 {
		o.Threshold = 0.8
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	s := &Screener{c: c, m: m, opts: o, queue: make(chan Job, o.QueueSize)}
	for i := 0; i < o.Workers; i++ {
		s.wg.Add(1)
		go s.work()
	}
	return s, nil
}

// Submit queues a job without blocking. It reports false when the queue is
// full or the screener is closed; the content is then not classified, which
// loses signal but never delays a request.
func (s *Screener) Submit(j Job) bool {
	if s.closed.Load() || j.Text == "" || (j.Session == "" && j.Subject == "") {
		return false
	}
	select {
	case s.queue <- j:
		s.stats.submitted.Add(1)
		return true
	default:
		s.stats.dropped.Add(1)
		s.opts.Logger.Warn("semantic screening queue full; content not classified", "tenant", string(j.Tenant))
		return false
	}
}

// Close stops accepting work and waits for queued jobs to finish.
func (s *Screener) Close() {
	if s.closed.Swap(true) {
		return
	}
	close(s.queue)
	s.wg.Wait()
}

// Stats returns the counters.
func (s *Screener) Stats() Stats {
	return Stats{
		Submitted:  s.stats.submitted.Load(),
		Dropped:    s.stats.dropped.Load(),
		Classified: s.stats.classified.Load(),
		Flagged:    s.stats.flagged.Load(),
		Failed:     s.stats.failed.Load(),
	}
}

func (s *Screener) work() {
	defer s.wg.Done()
	for j := range s.queue {
		ctx, cancel := context.WithTimeout(context.Background(), s.opts.Timeout)
		res, err := s.c.Classify(ctx, j.Text)
		cancel()
		if err != nil {
			s.stats.failed.Add(1)
			// The content itself is never logged.
			s.opts.Logger.Warn("semantic classification failed", "tenant", string(j.Tenant), "error", err)
			continue
		}
		s.stats.classified.Add(1)
		if res.Injection && res.Score >= s.opts.Threshold {
			s.stats.flagged.Add(1)
			s.m.Mark(j.Tenant, j.Session, j.Subject, taint.Finding{
				Class: ClassSemantic, Source: j.Source, Origin: "semantic",
			})
			s.opts.Logger.Info("semantic classifier flagged content",
				"tenant", string(j.Tenant), "source", j.Source, "score", res.Score, "label", res.Label)
		}
	}
}
