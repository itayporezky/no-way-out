package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/itayporezky/no-way-out/internal/sweep"
)

// world is a small AWS with a single slot, number 4: what exists after each step, and what
// goes wrong. many_test.go has one with all slots.
type world struct {
	t      *testing.T
	timer  bool
	lock   string // the lab that has the slot
	exists bool   // anything a lab costs money for

	calls    []string
	fail     map[string]error
	before   func(step string) // runs before each step
	dieAt    int               // the process is killed before this call, counted from 1
	sweeps   int               // how many passes a sweep needs
	initTime time.Duration
}

var errBroken = errors.New("broken")

type killed struct{}

func (w *world) step(name string) error {
	w.calls = append(w.calls, name)
	if len(w.calls) == w.dieAt {
		panic(killed{})
	}
	if w.before != nil {
		w.before(name)
	}
	return w.fail[name]
}

func (w *world) StartTimer(context.Context, Lab) error {
	err := w.step("start timer")
	w.timer = err == nil
	return err
}

func (w *world) StopTimer(context.Context, string) error {
	if err := w.step("stop timer"); err != nil {
		return err
	}
	w.timer = false
	return nil
}

func (w *world) TakeLock(_ context.Context, lab Lab) (int, error) {
	if err := w.step("take lock"); err != nil {
		return 0, err
	}
	if w.lock != "" {
		return 0, errors.New("taken")
	}
	w.lock = lab.ID
	return 4, nil
}

func (w *world) ClearSlot(_ context.Context, slot int) error {
	if slot != 4 {
		w.t.Errorf("cleared slot %d, but the lab has slot 4", slot)
	}
	return w.step("clear slot")
}

func (w *world) ReleaseLock(_ context.Context, labID string) error {
	if err := w.step("release lock"); err != nil {
		return err
	}
	if w.lock == labID {
		w.lock = ""
	}
	return nil
}

func (w *world) Init(time.Duration) error {
	time.Sleep(w.initTime)
	return w.step("init")
}

func (w *world) Apply(limit time.Duration, slot int) error {
	if slot != 4 {
		w.t.Errorf("built in slot %d, but the lab has slot 4", slot)
	}
	if limit < minApply {
		w.t.Errorf("apply was started with only %s", limit)
	}
	err := w.step("apply")
	w.exists = true // also when it fails: it may have made half a lab
	return err
}

func (w *world) Destroy(context.Context, Lab) error {
	err := w.step("destroy")
	if err == nil {
		w.exists = false
	}
	return err
}

func (w *world) Sweep(context.Context, string) ([]sweep.Resource, error) {
	if err := w.step("sweep"); err != nil {
		return nil, err
	}
	if w.exists && w.sweeps > 1 {
		w.sweeps--
		return []sweep.Resource{{Type: "vpc", ID: "vpc-1"}}, nil
	}
	w.exists = false
	return nil, nil
}

// checkSafe is the promise of this package: a lab or its lock is never left without
// a timer that will delete it.
func (w *world) checkSafe() {
	w.t.Helper()
	if !w.timer && (w.exists || w.lock == "a") {
		w.t.Errorf("no timer, but exists=%v lock=%q after %v", w.exists, w.lock, w.calls)
	}
}

func (w *world) runner() Runner {
	return Runner{Steps: w, Log: func(format string, args ...any) { w.t.Logf(format, args...) }}
}

// inBubble runs a test with a fake clock, so waiting takes no real time.
func inBubble(t *testing.T, name string, test func(t *testing.T, lab Lab)) {
	t.Run(name, func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test(t, Lab{ID: "a", ExpiresAt: time.Now().Add(time.Hour)})
		})
	})
}

func wantCalls(t *testing.T, w *world, want ...string) {
	t.Helper()
	if !slices.Equal(w.calls, want) {
		t.Errorf("steps were\n  %v, want\n  %v", w.calls, want)
	}
}

func TestCreateOrder(t *testing.T) {
	inBubble(t, "all goes well", func(t *testing.T, lab Lab) {
		w := &world{t: t}
		if err := w.runner().Create(t.Context(), lab); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, w, "start timer", "take lock", "clear slot", "init", "apply")
		if !w.timer || !w.exists || w.lock != "a" {
			t.Errorf("want a running lab with a timer and a slot: %+v", w)
		}
	})
}

func TestCreateFails(t *testing.T) {
	tests := []struct {
		fails []string
		calls []string
	}{
		{[]string{"start timer"}, []string{"start timer"}},
		{[]string{"take lock"}, []string{"start timer", "take lock", "release lock", "stop timer"}},
		{[]string{"init"}, []string{"start timer", "take lock", "clear slot", "init", "release lock", "stop timer"}},
		// A failed apply leaves a state file that may be incomplete, so the timer stays
		{[]string{"apply"}, []string{"start timer", "take lock", "clear slot", "init", "apply", "destroy", "sweep", "release lock"}},
		{[]string{"apply", "destroy"}, []string{"start timer", "take lock", "clear slot", "init", "apply", "destroy", "sweep", "release lock"}},
		{[]string{"init", "release lock"}, []string{"start timer", "take lock", "clear slot", "init", "release lock"}},
		{[]string{"init", "stop timer"}, []string{"start timer", "take lock", "clear slot", "init", "release lock", "stop timer"}},
	}
	for _, test := range tests {
		inBubble(t, strings.Join(test.fails, " and "), func(t *testing.T, lab Lab) {
			w := &world{t: t, fail: map[string]error{}}
			for _, step := range test.fails {
				w.fail[step] = errBroken
			}
			if err := w.runner().Create(t.Context(), lab); !errors.Is(err, errBroken) {
				t.Errorf("error is %v", err)
			}
			wantCalls(t, w, test.calls...)
			w.checkSafe()
			if w.exists {
				t.Error("something is left of the lab")
			}
		})
	}

	inBubble(t, "apply, and then nothing can be deleted", func(t *testing.T, lab Lab) {
		w := &world{t: t, fail: map[string]error{"apply": errBroken, "destroy": errBroken, "sweep": errBroken}}
		if err := w.runner().Create(t.Context(), lab); err == nil {
			t.Error("no error")
		}
		if !w.timer || w.lock != "a" {
			t.Errorf("the timer and the lock must stay: %+v", w)
		}
	})
}

// A dead lab's route in the hub can look alive for some seconds more.
func TestClearSlot(t *testing.T) {
	inBubble(t, "works after a moment", func(t *testing.T, lab Lab) {
		w := &world{t: t, fail: map[string]error{"clear slot": errBroken}}
		tries := 0
		w.before = func(step string) {
			if step == "clear slot" {
				if tries++; tries == 3 {
					w.fail = nil
				}
			}
		}
		if err := w.runner().Create(t.Context(), lab); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, w, "start timer", "take lock", "clear slot", "clear slot", "clear slot", "init", "apply")
	})
	inBubble(t, "never works, so nothing is built", func(t *testing.T, lab Lab) {
		w := &world{t: t, fail: map[string]error{"clear slot": errBroken}}
		started := time.Now()
		if err := w.runner().Create(t.Context(), lab); !errors.Is(err, errBroken) {
			t.Errorf("error is %v", err)
		}
		if slices.Contains(w.calls, "init") || w.lock != "" || w.timer {
			t.Errorf("something was built, or a slot or a timer is left: %v", w.calls)
		}
		if took := time.Since(started); took > 2*clearFor {
			t.Errorf("gave up after %s", took)
		}
	})
}

func TestLockIsTaken(t *testing.T) {
	inBubble(t, "by another lab", func(t *testing.T, lab Lab) {
		w := &world{t: t, lock: "other"}
		if err := w.runner().Create(t.Context(), lab); err == nil {
			t.Error("no error")
		}
		wantCalls(t, w, "start timer", "take lock", "release lock", "stop timer")
		if w.lock != "other" || w.timer {
			t.Errorf("want the other lab's lock and no timer: %+v", w)
		}
	})
	inBubble(t, "by us, but the answer got lost", func(t *testing.T, lab Lab) {
		w := &world{t: t, fail: map[string]error{"take lock": errBroken}}
		w.before = func(step string) {
			if step == "take lock" {
				w.lock = "a"
			}
		}
		_ = w.runner().Create(t.Context(), lab)
		if w.lock != "" || w.timer {
			t.Errorf("want no lock and no timer: %+v", w)
		}
	})
}

// Ctrl-C during any step: that step ends, and then everything is deleted.
func TestCtrlC(t *testing.T) {
	for _, during := range []string{"start timer", "take lock", "clear slot", "init", "apply"} {
		inBubble(t, during, func(t *testing.T, lab Lab) {
			ctx, stop := context.WithCancel(t.Context())
			w := &world{t: t}
			w.before = func(step string) {
				if step == during {
					stop()
				}
			}
			if err := w.runner().Create(ctx, lab); !errors.Is(err, context.Canceled) {
				t.Errorf("error is %v", err)
			}
			if w.exists || w.lock != "" || w.timer {
				t.Errorf("something is left: %+v", w)
			}
		})
	}
}

// Kill the program before every single step of a create and a delete.
func TestKilledAnywhere(t *testing.T) {
	scenarios := map[string]map[string]error{
		"all goes well":     {},
		"the apply fails":   {"apply": errBroken},
		"the destroy fails": {"destroy": errBroken},
	}
	for name, fail := range scenarios {
		for dieAt := 1; dieAt <= 10; dieAt++ {
			inBubble(t, fmt.Sprintf("%s, killed at step %d", name, dieAt), func(t *testing.T, lab Lab) {
				w := &world{t: t, fail: fail, dieAt: dieAt, sweeps: 2}
				func() {
					defer func() {
						if reason := recover(); reason != nil && reason != (killed{}) {
							panic(reason)
						}
					}()
					if w.runner().Create(t.Context(), lab) == nil {
						_ = w.runner().Delete(t.Context(), lab, true)
					}
				}()
				w.checkSafe()
			})
		}
	}
}

func TestTooLittleTime(t *testing.T) {
	inBubble(t, "from the start", func(t *testing.T, lab Lab) {
		lab.ExpiresAt = time.Now().Add(quietEnd + minApply - time.Second)
		w := &world{t: t}
		if err := w.runner().Create(t.Context(), lab); err == nil {
			t.Error("no error")
		}
		wantCalls(t, w)
	})
	inBubble(t, "after a slow init", func(t *testing.T, lab Lab) {
		lab.ExpiresAt = time.Now().Add(9 * time.Minute)
		w := &world{t: t, initTime: 2 * time.Minute}
		if err := w.runner().Create(t.Context(), lab); err == nil {
			t.Error("no error")
		}
		wantCalls(t, w, "start timer", "take lock", "clear slot", "init", "release lock", "stop timer")
	})
}

// OpenTofu's limit stands still while the laptop sleeps, but the timer goes on. It
// can find nothing and end before the lab is built.
func TestLaptopSleepsDuringApply(t *testing.T) {
	inBubble(t, "until after the end", func(t *testing.T, lab Lab) {
		w := &world{t: t}
		w.before = func(step string) {
			if step == "apply" {
				time.Sleep(90 * time.Minute)
				w.lock, w.timer = "", false
			}
		}
		if err := w.runner().Create(t.Context(), lab); err == nil {
			t.Error("no error")
		}
		wantCalls(t, w, "start timer", "take lock", "clear slot", "init", "apply", "sweep", "sweep", "release lock")
		w.checkSafe()
	})
}

func TestTofuLimit(t *testing.T) {
	inBubble(t, "limit", func(t *testing.T, lab Lab) {
		for expiresIn, want := range map[time.Duration]time.Duration{
			2 * time.Hour:    20 * time.Minute,
			25 * time.Minute: 20 * time.Minute,
			12 * time.Minute: 7 * time.Minute,
			time.Minute:      -4 * time.Minute,
		} {
			if got := TofuLimit(Lab{ExpiresAt: time.Now().Add(expiresIn)}); got != want {
				t.Errorf("a lab of %s: limit %s, want %s", expiresIn, got, want)
			}
		}
		if got := TofuLimit(Lab{}); got > 0 {
			t.Errorf("a lab with an unknown end: limit %s, want none", got)
		}
	})
}

func TestTest(t *testing.T) {
	running := func(t *testing.T) *world { return &world{t: t, timer: true, lock: "a", exists: true} }
	deleted := []string{"destroy", "sweep", "release lock", "stop timer"}

	for name, test := range map[string]struct {
		keep  bool
		err   error
		calls []string
	}{
		"keeps a good lab":                  {true, nil, nil},
		"deletes a bad one":                 {false, nil, deleted},
		"deletes one that was not tested":   {true, errBroken, deleted},
		"deletes a bad one with a bad test": {false, errBroken, deleted},
	} {
		inBubble(t, name, func(t *testing.T, lab Lab) {
			w := running(t)
			err := w.runner().Test(t.Context(), lab, func(context.Context) (bool, error) { return test.keep, test.err })
			if !errors.Is(err, test.err) {
				t.Errorf("error is %v, want %v", err, test.err)
			}
			wantCalls(t, w, test.calls...)
			w.checkSafe()
		})
	}
	inBubble(t, "deletes after Ctrl-C, whatever the test says", func(t *testing.T, lab Lab) {
		ctx, stop := context.WithCancel(t.Context())
		w := running(t)
		err := w.runner().Test(ctx, lab, func(context.Context) (bool, error) { stop(); return true, nil })
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error is %v", err)
		}
		wantCalls(t, w, deleted...)
	})
	inBubble(t, "stops the test before the timer comes", func(t *testing.T, lab Lab) {
		w := running(t)
		err := w.runner().Test(t.Context(), lab, func(ctx context.Context) (bool, error) {
			<-ctx.Done()
			if left := time.Until(lab.ExpiresAt); left != quietEnd {
				t.Errorf("the test ended %s before the lab expires, want %s", left, quietEnd)
			}
			return false, nil
		})
		if err != nil || w.exists {
			t.Errorf("error is %v, exists: %v", err, w.exists)
		}
	})
	inBubble(t, "does not keep a lab that expired while the laptop slept", func(t *testing.T, lab Lab) {
		w := running(t)
		err := w.runner().Test(t.Context(), lab, func(context.Context) (bool, error) {
			time.Sleep(90 * time.Minute)
			return true, nil
		})
		if err == nil || w.exists {
			t.Errorf("error is %v, exists: %v", err, w.exists)
		}
	})
}

func TestDelete(t *testing.T) {
	running := func(t *testing.T) *world { return &world{t: t, timer: true, lock: "a", exists: true} }

	inBubble(t, "in order, and the timer last", func(t *testing.T, lab Lab) {
		w := running(t)
		if err := w.runner().Delete(t.Context(), lab, true); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, w, "destroy", "sweep", "release lock", "stop timer")
	})
	inBubble(t, "the timer stays if another computer may still be building", func(t *testing.T, lab Lab) {
		w := running(t)
		if err := w.runner().Delete(t.Context(), lab, false); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, w, "destroy", "sweep", "release lock")
	})
	inBubble(t, "sweeps until nothing is left", func(t *testing.T, lab Lab) {
		w := running(t)
		w.sweeps, w.fail = 3, map[string]error{"destroy": errBroken}
		if err := w.runner().Delete(t.Context(), lab, true); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, w, "destroy", "sweep", "sweep", "sweep", "release lock")
	})
	inBubble(t, "keeps the lock and the timer if something stays", func(t *testing.T, lab Lab) {
		w := running(t)
		w.sweeps, w.fail = 1000, map[string]error{"destroy": errBroken}
		if err := w.runner().Delete(t.Context(), lab, true); err == nil {
			t.Error("no error")
		}
		if !w.timer || w.lock != "a" {
			t.Errorf("the timer and the lock must stay: %+v", w)
		}
	})
	inBubble(t, "skips OpenTofu if the timer is due", func(t *testing.T, lab Lab) {
		w := running(t)
		if err := w.runner().Delete(t.Context(), Lab{ID: "a"}, true); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, w, "sweep", "sweep", "release lock")
	})
	inBubble(t, "looks again if no timer may be left, because AWS lists can be late", func(t *testing.T, lab Lab) {
		w := running(t)
		w.timer = false
		listed := time.Now().Add(30 * time.Second)
		w.before = func(step string) {
			if step == "release lock" && w.exists {
				t.Error("the lock was released while something was left")
			}
		}
		late := lateList{w, listed}
		runner := w.runner()
		runner.Steps = late
		if err := runner.Delete(t.Context(), Lab{ID: "a"}, false); err != nil {
			t.Fatal(err)
		}
		if w.exists {
			t.Error("something is left")
		}
	})
}

// lateList is a world where AWS does not list the lab before a certain time.
type lateList struct {
	*world
	from time.Time
}

func (l lateList) Sweep(ctx context.Context, labID string) ([]sweep.Resource, error) {
	if time.Now().Before(l.from) {
		return nil, l.step("sweep")
	}
	return l.world.Sweep(ctx, labID)
}
