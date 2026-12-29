// Package lifecycle creates and deletes a lab, one step at a time.
//
// The rule behind the order: whenever anything of a lab exists, a timer inside AWS
// is running that deletes it without us. So the timer starts first and stops last.
// We can be killed between any two steps and the lab still goes away.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/itayporezky/no-way-out/internal/sweep"
)

const (
	maxTofu    = 20 * time.Minute // longest single OpenTofu run
	quietEnd   = 5 * time.Minute  // before the lab expires, nothing builds any more
	minApply   = 6 * time.Minute  // the tunnel endpoint alone can take this long
	sweepFor   = 10 * time.Minute
	sweepPause = 15 * time.Second
	stragglers = time.Minute // until AWS surely lists what was created last
)

// Lab is what every step needs to know.
type Lab struct {
	ID        string
	ExpiresAt time.Time
}

// Steps are the single actions, against real AWS or a fake in tests.
type Steps interface {
	StartTimer(ctx context.Context, lab Lab) error
	StopTimer(ctx context.Context, labID string) error
	TakeLock(ctx context.Context, lab Lab) error
	// ReleaseLock succeeds if this lab does not hold the lock afterwards. It must
	// leave another lab's lock alone.
	ReleaseLock(ctx context.Context, labID string) error
	Init(limit time.Duration) error
	Apply(limit time.Duration) error
	// Destroy runs 'tofu destroy' within TofuLimit. It fails if there is no state
	// file, because then it deleted nothing.
	Destroy(ctx context.Context, lab Lab) error
	// Sweep deletes by tag, once, and returns what is still there.
	Sweep(ctx context.Context, labID string) ([]sweep.Resource, error)
}

// Runner runs the steps in order and tells the user about each one.
type Runner struct {
	Steps Steps
	Log   func(format string, args ...any)
}

// TofuLimit is how long an OpenTofu run may take from now on. It ends before the
// lab expires, so the timer never deletes a lab that is still being built.
func TofuLimit(lab Lab) time.Duration {
	// In this order: for an unknown, zero end time, subtracting last would overflow
	return min(maxTofu, time.Until(lab.ExpiresAt.Add(-quietEnd)))
}

func enoughTime(lab Lab) error {
	if limit := TofuLimit(lab); limit < minApply {
		return fmt.Errorf("the lab expires at %s, which leaves too little time to build it: %s, and it needs %s",
			clock(lab.ExpiresAt), limit.Round(time.Second), minApply)
	}
	return nil
}

// Create builds a lab. If it fails, or ctx is cancelled by Ctrl-C, it deletes what
// it made.
func (r Runner) Create(ctx context.Context, lab Lab) error {
	// Ctrl-C counts between steps only. A step that has begun always ends, so we
	// never have to guess whether it did something.
	work := context.WithoutCancel(ctx)

	if err := enoughTime(lab); err != nil {
		return err
	}
	if err := r.Steps.StartTimer(work, lab); err != nil {
		return fmt.Errorf("start the timer, so nothing was created: %w", err)
	}
	r.Log("timer started: AWS deletes this lab at %s, with or without us", clock(lab.ExpiresAt))

	if err := r.lock(ctx, work, lab); err != nil {
		// Even a failed call may have taken the lock, if only the answer got lost
		return errors.Join(err, r.unlock(work, lab, true))
	}

	applied, err := r.build(ctx, lab)
	if err == nil {
		return nil
	}
	r.Log("creating the lab failed, deleting it: %v", err)
	if !applied {
		return errors.Join(err, r.unlock(work, lab, true))
	}
	// After Ctrl-C the apply itself went well, so its state file is complete
	return errors.Join(err, r.Delete(work, lab, errors.Is(err, context.Canceled)))
}

func (r Runner) lock(ctx, work context.Context, lab Lab) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("stopped before taking the lock: %w", err)
	}
	if err := r.Steps.TakeLock(work, lab); err != nil {
		return err
	}
	r.Log("lock taken")
	return nil
}

// build reports whether an apply was started, because only then can anything exist.
func (r Runner) build(ctx context.Context, lab Lab) (applied bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("stopped before building: %w", err)
	}
	if err := r.Steps.Init(TofuLimit(lab)); err != nil {
		return false, fmt.Errorf("tofu init: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("stopped before building: %w", err)
	}
	// Again, because the steps so far took time
	if err := enoughTime(lab); err != nil {
		return false, err
	}
	limit := TofuLimit(lab)
	r.Log("building the lab, this takes about 6 minutes and at most %s", limit.Round(time.Second))
	if err := r.Steps.Apply(limit); err != nil {
		return true, fmt.Errorf("tofu apply: %w", err)
	}
	// The limit does not count while this computer sleeps. The timer may have come and
	// gone in the meantime, so look at the clock again.
	if TofuLimit(lab) < 0 {
		return true, errors.New("the lab expired while it was being built, or is about to")
	}
	if err := ctx.Err(); err != nil {
		return true, fmt.Errorf("stopped after building: %w", err)
	}
	return true, nil
}

// Test tests a lab that Create has just built. Then it deletes the lab, unless the
// test says to keep it. The test must end when its ctx does: after Ctrl-C, and before
// the timer comes. If we are killed instead, the timer deletes the lab.
func (r Runner) Test(ctx context.Context, lab Lab, test func(context.Context) (keep bool, err error)) error {
	limited, cancel := context.WithDeadline(ctx, lab.ExpiresAt.Add(-quietEnd))
	defer cancel()
	keep, err := test(limited)
	if err == nil {
		err = ctx.Err() // Ctrl-C, maybe in the last moment
	}
	// As after a build: the deadline stands still while this computer sleeps
	if err == nil && keep && TofuLimit(lab) < 0 {
		err = errors.New("the lab expired while it was being tested, or is about to")
	}
	if err == nil && keep {
		return nil
	}
	return errors.Join(err, r.Delete(context.WithoutCancel(ctx), lab, true))
}

// Delete removes everything of a lab, then its lock, then its timer.
//
// sure means that nothing can still be building this lab and its state file is
// complete. In doubt the timer stays: it costs nothing and looks again at expiry.
func (r Runner) Delete(ctx context.Context, lab Lab, sure bool) error {
	alone := TofuLimit(lab) < time.Minute // the timer may have come and gone
	if alone {
		r.Log("the timer is due or the end time is not known, so skipping OpenTofu and deleting by tag")
		sure = false
	} else {
		r.Log("deleting the lab with OpenTofu")
		if err := r.Steps.Destroy(ctx, lab); err != nil {
			r.Log("OpenTofu did not delete the lab, going on by tag: %v", err)
			sure = false
		}
	}

	// Always, because a killed apply can create things its state file never saw
	pass := func() ([]sweep.Resource, error) { return r.Steps.Sweep(ctx, lab.ID) }
	err := r.Repeat(pass)
	if err == nil && alone {
		// AWS lists can be late, and no timer may be left to look again. So do what it
		// does: look twice.
		r.Log("nothing left, looking again in %s", stragglers)
		time.Sleep(stragglers)
		err = r.Repeat(pass)
	}
	if err != nil {
		return fmt.Errorf("%w. The lock and the timer stay", err)
	}
	r.Log("nothing left of %s", lab.ID)
	return r.unlock(ctx, lab, sure)
}

// Repeat runs a pass that deletes by tag until it says that nothing is left.
func (r Runner) Repeat(pass func() ([]sweep.Resource, error)) error {
	deadline := time.Now().Add(sweepFor)
	for {
		left, err := pass()
		if err == nil && len(left) == 0 {
			return nil
		}
		// An error is not "nothing left", so it also means another round
		if err != nil {
			err = fmt.Errorf("delete by tag: %w", err)
		} else {
			err = fmt.Errorf("still there: %s", names(left))
		}
		if time.Now().After(deadline) {
			return err
		}
		r.Log("%v", err)
		time.Sleep(sweepPause)
	}
}

// unlock ends a lab of which nothing exists any more.
func (r Runner) unlock(ctx context.Context, lab Lab, sure bool) error {
	if err := r.Steps.ReleaseLock(ctx, lab.ID); err != nil {
		return fmt.Errorf("release the lock, so the timer stays: %w", err)
	}
	r.Log("%s holds no lock any more", lab.ID)
	if !sure {
		r.Log("the timer was not stopped. If it still waits, it looks once more when the lab expires")
		return nil
	}
	if err := r.Steps.StopTimer(ctx, lab.ID); err != nil {
		// Harmless: it finds nothing, and it never touches another lab
		r.Log("could not stop the timer, it will find nothing to delete: %v", err)
		return nil
	}
	r.Log("timer stopped")
	return nil
}

func names(resources []sweep.Resource) string {
	var names []string
	for _, resource := range resources {
		names = append(names, resource.Type+" "+resource.ID)
	}
	return strings.Join(names, ", ")
}

// clock shows a time the way the log lines do, in local time
func clock(t time.Time) string { return t.Local().Format("15:04:05") }
