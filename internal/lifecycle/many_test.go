package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/itayporezky/no-way-out/internal/fakeaws"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sweep"
)

// account is one fake AWS account for many labs. The slots and the sweeps are the real
// code. Only OpenTofu and the timers are made up.
type account struct {
	t   *testing.T
	ec2 *fakeaws.EC2
	s3  *fakeaws.S3

	mu     sync.Mutex
	timers map[string]context.CancelFunc
}

// inAccount is the account as one lab sees it.
type inAccount struct {
	*account
	labID string
}

// StartTimer does what terraform/control/timer.tf does, without help from anybody.
func (a *account) StartTimer(_ context.Context, lab Lab) error {
	ctx, stop := context.WithCancel(context.Background())
	a.mu.Lock()
	a.timers[lab.ID] = stop
	a.mu.Unlock()
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(lab.ExpiresAt)):
		}
		for range 2 {
			for {
				if left, err := sweep.Delete(ctx, a.ec2, lab.ID); err == nil && len(left) == 0 {
					break
				}
				time.Sleep(30 * time.Second)
			}
			time.Sleep(time.Minute)
		}
		if _, err := lock.Release(ctx, a.s3, "data", lab.ID); err != nil {
			a.t.Error(err)
		}
	}()
	return nil
}

func (a *account) StopTimer(_ context.Context, labID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.timers[labID]()
	return nil
}

func (a *account) TakeLock(ctx context.Context, lab Lab) (int, error) {
	return lock.Take(ctx, a.s3, "data", lab.ID, lab.ExpiresAt)
}

func (a *account) ReleaseLock(ctx context.Context, labID string) error {
	_, err := lock.Release(ctx, a.s3, "data", labID)
	return err
}

func (a *account) ClearSlot(ctx context.Context, slot int) error {
	return sweep.ClearRoute(ctx, a.ec2, lock.Addresses(slot))
}

func (a *account) Init(time.Duration) error { return nil }

// Apply fails if another lab has the same addresses, as AWS does.
func (l inAccount) Apply(_ time.Duration, slot int) error {
	time.Sleep(time.Minute)
	return l.ec2.Create(fakeaws.Lab(slot, l.labID)...)
}

func (a *account) Destroy(context.Context, Lab) error { return errors.New("no OpenTofu here") }

func (a *account) Sweep(ctx context.Context, labID string) ([]sweep.Resource, error) {
	return sweep.Delete(ctx, a.ec2, labID)
}

func (a *account) runner(labID string) Runner {
	return Runner{Steps: inAccount{a, labID}, Log: func(string, ...any) {}}
}

// startMany creates labs in the same moment and returns the errors of those that failed.
func (a *account) startMany(round string, count int, life time.Duration) []error {
	failed := make([]error, count)
	var all sync.WaitGroup
	for i := range count {
		all.Go(func() {
			lab := Lab{ID: fmt.Sprintf("%s-%d", round, i), ExpiresAt: time.Now().Add(life)}
			failed[i] = a.runner(lab.ID).Create(a.t.Context(), lab)
		})
	}
	all.Wait()
	return slices.DeleteFunc(failed, func(err error) bool { return err == nil })
}

func (a *account) taken() []lock.Lock {
	a.t.Helper()
	taken, err := lock.List(context.Background(), a.s3, "data")
	if err != nil {
		a.t.Fatal(err)
	}
	return taken
}

// Twelve labs start in the same moment. Nine are built and three are refused before
// anything exists. Then nobody touches them any more, as after kill -9, and nine timers go
// off in the same moment.
func TestManyLabsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &account{t: t, ec2: &fakeaws.EC2{Things: fakeaws.Hub()}, s3: &fakeaws.S3{}, timers: map[string]context.CancelFunc{}}

		for _, round := range []string{"first", "second"} { // the second one gets the same addresses again
			failed := a.startMany(round, lock.Slots+3, time.Hour)
			for _, err := range failed {
				var full *lock.FullError
				if !errors.As(err, &full) {
					t.Errorf("%s round: %v, want to hear that all slots are taken", round, err)
				}
			}
			networks := 0
			for _, id := range a.ec2.IDs() {
				if strings.HasPrefix(id, "vpc-"+round) {
					networks++
				}
			}
			if len(failed) != 3 || networks != lock.Slots || len(a.taken()) != lock.Slots {
				t.Fatalf("%s round: %d refused, %d networks, slots %v", round, len(failed), networks, a.taken())
			}

			time.Sleep(90 * time.Minute)
			if got, want := a.ec2.IDs(), (&fakeaws.EC2{Things: fakeaws.Hub()}).IDs(); !slices.Equal(got, want) {
				t.Errorf("%s round: the timers left\n%v\nwant only the hub\n%v", round, got, want)
			}
			if taken := a.taken(); len(taken) > 0 {
				t.Errorf("%s round: the timers left slots taken: %v", round, taken)
			}
		}
	})
}

// Lab A is deleted early, but its timer stays. Lab B gets its slot. Then A's timer goes off.
func TestOldTimerLeavesTheNextLabInTheSlotAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &account{t: t, ec2: &fakeaws.EC2{Things: fakeaws.Hub()}, s3: &fakeaws.S3{}, timers: map[string]context.CancelFunc{}}
		first := Lab{ID: "a", ExpiresAt: time.Now().Add(30 * time.Minute)}
		if err := a.runner("a").Create(t.Context(), first); err != nil {
			t.Fatal(err)
		}
		if err := a.runner("a").Delete(t.Context(), first, false); err != nil {
			t.Fatal(err)
		}
		next := Lab{ID: "b", ExpiresAt: time.Now().Add(2 * time.Hour)}
		if err := a.runner("b").Create(t.Context(), next); err != nil {
			t.Fatal(err)
		}
		before := a.ec2.IDs()

		time.Sleep(time.Hour)
		if after := a.ec2.IDs(); !slices.Equal(before, after) {
			t.Errorf("lab B changed from\n%v\nto\n%v", before, after)
		}
		if taken := a.taken(); len(taken) != 1 || taken[0].LabID != "b" || taken[0].Slot != 1 {
			t.Errorf("slots are %v, want only lab B in slot 1", taken)
		}
		if err := a.runner("b").Delete(t.Context(), next, true); err != nil {
			t.Error(err)
		}
		time.Sleep(3 * time.Hour) // a bubble ends only when all its timers have
	})
}
