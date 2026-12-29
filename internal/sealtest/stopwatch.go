package sealtest

import (
	"math"
	"slices"
	"sync"
	"time"
)

// Step is how long one part of a run took. Steps can overlap, so they do not add up to the
// whole time.
type Step struct {
	Name    string `json:"name"`
	Seconds int    `json:"seconds"`
}

// stopwatch measures steps. Several machines can do the same step at the same time. Then it
// counts from the first start to the last end.
type stopwatch struct {
	mu    sync.Mutex
	spans []span // in the order of their start
}

type span struct {
	name       string
	start, end time.Time
}

func (s *stopwatch) time(name string, do func()) {
	s.mu.Lock()
	at := slices.IndexFunc(s.spans, func(p span) bool { return p.name == name })
	if at < 0 {
		at = len(s.spans)
		s.spans = append(s.spans, span{name: name, start: time.Now()})
	}
	s.mu.Unlock()
	do()
	s.mu.Lock()
	s.spans[at].end = time.Now() // the last one to finish wins
	s.mu.Unlock()
}

func (s *stopwatch) steps() []Step {
	var steps []Step
	for _, p := range s.spans {
		steps = append(steps, NewStep(p.name, p.end.Sub(p.start)))
	}
	return steps
}

// NewStep rounds to whole seconds.
func NewStep(name string, took time.Duration) Step {
	return Step{Name: name, Seconds: int(math.Round(took.Seconds()))}
}
