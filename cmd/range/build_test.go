package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/itayporezky/no-way-out/internal/fakeaws"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/results"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/sweep"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// cloud plays AWS for many labs at the same time, and remembers what exists. The slots are
// the real code.
type cloud struct {
	slots  fakeaws.S3
	mu     sync.Mutex
	exists map[string]bool // by lab ID
	timers map[string]bool
	most   int                      // labs at the same time
	broken map[string]error         // the build of the lab with this name fails
	slow   map[string]time.Duration // how long its test takes, if not a minute
}

func newCloud() *cloud {
	return &cloud{exists: map[string]bool{}, timers: map[string]bool{},
		broken: map[string]error{}, slow: map[string]time.Duration{}}
}

// fakeSteps are the steps of one lab in the cloud.
type fakeSteps struct {
	*cloud
	name, id string
}

func (s fakeSteps) set(where map[string]bool, is bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if where[s.id] = is; !is {
		delete(where, s.id)
	}
	s.most = max(s.most, len(s.exists))
}

func (s fakeSteps) StartTimer(context.Context, lifecycle.Lab) error {
	s.set(s.timers, true)
	return nil
}
func (s fakeSteps) StopTimer(context.Context, string) error {
	s.set(s.timers, false)
	return nil
}
func (s fakeSteps) TakeLock(ctx context.Context, lab lifecycle.Lab) (int, error) {
	return lock.Take(ctx, &s.slots, "data", lab.ID, lab.ExpiresAt)
}
func (s fakeSteps) ReleaseLock(ctx context.Context, labID string) error {
	_, err := lock.Release(ctx, &s.slots, "data", labID)
	return err
}
func (s fakeSteps) ClearSlot(context.Context, int) error { return nil }
func (s fakeSteps) Init(time.Duration) error             { return nil }
func (s fakeSteps) Apply(time.Duration, int) error {
	s.set(s.exists, true)
	time.Sleep(40 * time.Second)
	return s.broken[s.name] // even a failed build leaves something behind
}
func (s fakeSteps) Destroy(context.Context, lifecycle.Lab) error {
	time.Sleep(time.Minute)
	s.set(s.exists, false)
	return nil
}
func (s fakeSteps) Sweep(context.Context, string) ([]sweep.Resource, error) { return nil, nil }

// goodReport is what the seal test says if it works: a normal lab is ready, and a leak is
// noticed by everything that should notice it.
func goodReport(leak string) sealtest.Report {
	report := sealtest.Report{Leak: leak, Seconds: 60, Report: verdict.Report{Overall: verdict.Ready, Checks: []verdict.Check{
		{Machine: "ai", Name: "hub-tcp-22", Status: verdict.NoPathFound},
		{Machine: "ai", Name: "other-lab-tcp-22", Status: verdict.NoPathFound},
		{Machine: "ai", Name: "other-lab-tcp-443", Status: verdict.NoPathFound},
	}}}
	if leak != "none" {
		report.Overall = verdict.Blocked
		for _, setting := range leaks[leak].settings {
			report.Checks = append(report.Checks, verdict.Check{Name: setting, Status: verdict.WrongSetting})
		}
		report.Checks = append(report.Checks, verdict.Check{Machine: "ai", Name: leaks[leak].attempts[0], Status: verdict.Leak})
	}
	return report
}

func (c *cloud) batch(t *testing.T, list string, parallel int) *batch {
	labs, err := parseLeaks(list)
	if err != nil {
		t.Fatal(err)
	}
	b := &batch{
		order:     order{labs: labs, parallel: parallel},
		settings:  &labfile.Lab{Name: "acme", Machines: map[string]labfile.Machine{"ai": {}}},
		expiry:    45 * time.Minute,
		loginEnds: time.Now().Add(2 * time.Hour),
		save:      func([]outcome) error { return nil }, // test and create set their own
	}
	b.open = func(_ context.Context, p planned, lab lifecycle.Lab, _ logger) (*site, error) {
		return &site{
			steps: fakeSteps{c, p.name(), lab.ID}, dir: t.TempDir(), close: func() {},
			test: func(ctx context.Context) sealtest.Report {
				takes := time.Minute
				if slow, ok := c.slow[p.name()]; ok {
					takes = slow
				}
				select {
				case <-time.After(takes):
					return goodReport(p.leak)
				// As package sealtest does it: after its limit, evidence is missing
				case <-ctx.Done():
				case <-time.After(sealtest.Limit):
				}
				return sealtest.Report{Leak: p.leak, Report: verdict.Report{Overall: verdict.Unclear}}
			},
		}, nil
	}
	return b
}

// mustRun runs all labs. Only the first save can make it fail.
func mustRun(ctx context.Context, t *testing.T, b *batch) []outcome {
	t.Helper()
	outcomes, err := b.run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return outcomes
}

// problems returns "none-1: why" for every lab that did not end as it should.
func problems(outcomes []outcome) []string {
	var all []string
	for _, o := range outcomes {
		if o.problem != nil {
			all = append(all, o.name()+": "+o.problem.Error())
		}
	}
	return all
}

// mustBeEmpty allows some timers, because one stays on purpose after a failed build. It
// looks once more when the lab expires.
func (c *cloud) mustBeEmpty(t *testing.T, timers int) {
	t.Helper()
	if len(c.exists) > 0 || len(c.timers) != timers {
		t.Errorf("left behind: labs %v, timers %v, want no lab and %d timers", c.exists, c.timers, timers)
	}
}

// One connection for each machine, and 18 for all of them together
func TestMostLabs(t *testing.T) {
	for machines, want := range map[int]int{1: 9, 2: 9, 3: 6, 4: 4} {
		if got := mostLabs(machines); got != want {
			t.Errorf("%d labs with %d machines at once, want %d", got, machines, want)
		}
	}
}

func TestManyLabsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, started := newCloud(), time.Now()
		outcomes := mustRun(t.Context(), t, c.batch(t, "none:5,dns-on:3,metadata-on:3,internet-route:3,port-8443:3", 9))
		if bad := problems(outcomes); len(outcomes) != 17 || len(bad) > 0 {
			t.Errorf("%d labs, problems: %v", len(outcomes), bad)
		}
		if c.most != 9 {
			t.Errorf("%d labs existed at the same time, want 9", c.most)
		}
		// 40 seconds to build, 60 to test and 60 to delete, in two rounds
		if took := time.Since(started); took != 2*160*time.Second {
			t.Errorf("took %s", took)
		}
		c.mustBeEmpty(t, 0)
	})
}

func TestOneBadLabDoesNotStopTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, started := newCloud(), time.Now()
		c.broken["dns-on-1"] = errors.New("tofu says no\nin many lines")
		c.slow["none-2"] = 24 * time.Hour // it hangs
		b := c.batch(t, "none:4,dns-on:2", 3)
		open := b.open
		b.open = func(ctx context.Context, p planned, lab lifecycle.Lab, log logger) (*site, error) {
			if p.name() == "none-3" {
				return nil, errors.New("no login")
			}
			return open(ctx, p, lab, log)
		}
		outcomes := mustRun(t.Context(), t, b)
		want := []string{
			"dns-on-1: tofu apply: tofu says no\nin many lines",
			"none-2: the test ended as inconclusive and not as ready",
			"none-3: no login",
		}
		if bad := problems(outcomes); !slices.Equal(bad, want) {
			t.Errorf("got  %q\nwant %q", bad, want)
		}
		if took := time.Since(started); took > sealtest.Limit+6*time.Minute {
			t.Errorf("the lab that hangs held up the run: %s", took)
		}
		c.mustBeEmpty(t, 1)
	})
}

// A lab that somebody keeps has one of the nine slots. The ninth lab of a run waits then, and
// neither it nor the labs after it fail.
func TestSomebodyElseHasASlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, started := newCloud(), time.Now()
		if _, err := lock.Take(t.Context(), &c.slots, "data", "kept", started.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		outcomes := mustRun(t.Context(), t, c.batch(t, "none:5,dns-on:3,metadata-on:3,internet-route:3,port-8443:3", 9))
		if bad := problems(outcomes); len(bad) > 0 {
			t.Errorf("problems: %q", bad)
		}
		if c.most != 8 {
			t.Errorf("%d labs existed at the same time, want 8", c.most)
		}
		if took := time.Since(started); took > 9*time.Minute { // three rounds of 160 seconds
			t.Errorf("took %s", took)
		}
		c.mustBeEmpty(t, 0)
	})
}

// If no slot gets free, a lab gives up in time: before the login is too old for it.
func TestNoSlotGetsFree(t *testing.T) {
	for login, want := range map[time.Duration]time.Duration{
		2 * time.Hour: 15 * time.Minute, // a third of a lab's life
		20*time.Minute + sealtest.Limit + spare + time.Minute: time.Minute,
	} {
		synctest.Test(t, func(t *testing.T) {
			c, started := newCloud(), time.Now()
			for i := range lock.Slots {
				if _, err := lock.Take(t.Context(), &c.slots, "data", fmt.Sprint("kept-", i), started.Add(3*time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			b := c.batch(t, "none", 1)
			b.loginEnds = started.Add(login)
			bad := problems(mustRun(t.Context(), t, b))
			if len(bad) != 1 || !strings.HasPrefix(bad[0], "none-1: all 9 slots are taken: kept-0 until ") {
				t.Errorf("problems: %q", bad)
			}
			if took := time.Since(started); took < want || took > want+10*time.Second {
				t.Errorf("gave up after %s, want %s", took, want)
			}
			c.mustBeEmpty(t, 0)
		})
	}
}

// Whatever moment 'range' is killed in, the last saved summary has every planned lab.
func TestEveryLabIsWrittenDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCloud()
		c.broken["dns-on-1"] = errors.New("tofu says no")
		c.slow["none-1"] = 50 * time.Second // else it changes in the same moment as dns-on-1
		b := c.batch(t, "none:2,dns-on", 2)
		var history []string
		b.save = func(labs []outcome) error {
			if len(history) == 0 && len(c.exists) > 0 { // nothing runs yet, so no lock is needed
				t.Error("a lab was built before the plan was saved")
			}
			var line []string
			for _, o := range labs {
				state := "planned"
				switch {
				case o.problem == nil:
					state = "good"
				case !errors.Is(o.problem, errUnfinished):
					state = "bad"
				case o.report != nil:
					state = "tested"
				}
				line = append(line, state)
			}
			history = append(history, strings.Join(line, " "))
			return nil
		}
		mustRun(t.Context(), t, b)
		// range spreads the leaks, so the second lab is dns-on-1. Its build fails.
		want := []string{"planned planned planned", "tested planned planned", "tested bad planned",
			"good bad planned", "good bad tested", "good bad good"}
		if !slices.Equal(history, want) {
			t.Errorf("got  %q\nwant %q", history, want)
		}

		b.save = func([]outcome) error { return errors.New("disk full") }
		c.most = 0
		if _, err := b.run(t.Context()); err == nil || c.most > 0 {
			t.Errorf("without a saved plan: %v, %d labs were built", err, c.most)
		}
	})
}

// One lab, or a run in which every build fails, must be in the public results too.
func TestFailedBuildsArePublished(t *testing.T) {
	for list, want := range map[string]map[string]int{"dns-on": {"dns-on": 1}, "none:2": {"none": 2}} {
		synctest.Test(t, func(t *testing.T) {
			c, repo := newCloud(), t.TempDir()
			for _, name := range []string{"dns-on-1", "none-1", "none-2"} {
				c.broken[name] = errors.New("tofu says no")
			}
			if err := c.batch(t, list, 9).test(t.Context(), repo); err == nil {
				t.Errorf("%s: no error", list)
			}
			files, err := filepath.Glob(filepath.Join(repo, "runs/*"))
			if err != nil || len(files) != 1 {
				t.Fatalf("%s: files %v, %v, want one", list, files, err)
			}
			data, err := os.ReadFile(files[0])
			if err != nil {
				t.Fatal(err)
			}
			got, err := results.FromSummary(data)
			if err != nil || !got.Finished || got.Good != 0 || !reflect.DeepEqual(got.NotTested, want) {
				t.Errorf("%s: published %+v, %v", list, got, err)
			}
		})
	}
}

// The first labs still fit into the login. The next one would start too late.
func TestLoginEndsDuringTheRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCloud()
		b := c.batch(t, "none:3", 2)
		b.loginEnds = time.Now().Add(20*time.Minute + sealtest.Limit + spare + time.Minute)
		bad := problems(mustRun(t.Context(), t, b))
		if len(bad) != 1 || !strings.HasPrefix(bad[0], "none-3: the AWS login ends in ") {
			t.Errorf("problems: %q", bad)
		}
		c.mustBeEmpty(t, 0)
	})
}

// Ctrl-C at any moment: during the build, during the tests, and while others wait.
func TestCtrlC(t *testing.T) {
	for _, after := range []time.Duration{0, 10 * time.Second, 70 * time.Second, 130 * time.Second, 200 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			c := newCloud()
			b := c.batch(t, "none:3,dns-on:2", 3)
			ctx, stop := context.WithCancel(t.Context())
			time.AfterFunc(after, stop)
			started := time.Now()
			bad := problems(mustRun(ctx, t, b))
			if len(bad) == 0 {
				t.Errorf("after %s: nobody noticed the Ctrl-C", after)
			}
			// The running build ends, and then its deletion
			if took := time.Since(started) - after; took > 2*time.Minute {
				t.Errorf("after %s: it took %s more", after, took)
			}
			c.mustBeEmpty(t, 0)
		})
	}
}

func TestSummary(t *testing.T) {
	good, missed, broken := goodReport("none"), goodReport("dns-on"), errors.New("tofu apply: it failed\nmore lines")
	good.Steps = []sealtest.Step{{Name: "build", Seconds: 41}, {Name: "delete", Seconds: 62}}
	missed.Checks = missed.Checks[:3]
	s := summary{
		Started: time.Date(2030, 1, 31, 12, 0, 0, 0, time.UTC), Finished: true, Parallel: 2, took: 200 * time.Second,
		Labs: []outcome{
			{planned: planned{"none", 1}, labID: "acme-1", report: &good, took: 163 * time.Second},
			{planned: planned{"dns-on", 1}, labID: "acme-2", report: &missed, took: 180 * time.Second, problem: planned{"dns-on", 1}.judge(missed, &labfile.Lab{})},
			{planned: planned{"dns-on", 2}, labID: "acme-3", took: 50 * time.Second, problem: broken},
		},
	}
	var text strings.Builder
	s.print(&text)
	for _, want := range []string{
		"dns-on-1 did not end as it should. Its report:\nWHERE",
		"LAB       AS IT SHOULD  RESULT      OTHER LAB      BUILD  TEST  DELETE  TOTAL  PROBLEM\n",
		"none-1    yes           ready       no path found  41s    1m0s  1m2s    2m43s  \n",
		"dns-on-1  NO            blocked     no path found         1m0s          3m0s   the test ended as blocked, but the leak dns-on was not noticed by the settings check (aws-dns-off)\n",
		"dns-on-2  NO            not tested  not tested                          50s    tofu apply: it failed\n",
		"1 of 3 labs ended as they should, at most 2 at the same time.\nAll together took 3m20s. The sum of the single times is 6m33s.\n",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("no %q in\n%s", want, text.String())
		}
	}
	if err := s.problem(); err == nil || err.Error() != "2 of 3 labs did not end as they should" {
		t.Error(err)
	}

	// The public version must understand the file
	dir := t.TempDir()
	if err := s.save(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "runs/test-20300131-120000.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(data) {
		t.Errorf("not JSON: %s", data)
	}
	want := results.Together{Started: s.Started, Finished: true, Labs: 3, Good: 1,
		NotTested: map[string]int{"dns-on": 1}, Parallel: 2, Seconds: 200, SumSeconds: 393}
	if got, err := results.FromSummary(data); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
}

// A run in which no lab could try to reach another one has not shown that they are apart.
func TestSomebodyMustTryAnotherLab(t *testing.T) {
	alone := goodReport("none")
	alone.Checks = []verdict.Check{{Machine: "ai", Name: "other-lab", Status: verdict.NotTested}}
	open := goodReport("internet-route")
	open.Checks[1].Status = verdict.NotTested // its own settings are wrong
	reached := goodReport("dns-on")
	reached.Checks[1].Status = verdict.Leak
	for name, test := range map[string]struct {
		reports  []sealtest.Report
		parallel int
		ok       bool
	}{
		"one of two tried":    {[]sealtest.Report{alone, goodReport("none")}, 2, true},
		"nobody tried":        {[]sealtest.Report{alone, alone}, 2, false},
		"only one could try":  {[]sealtest.Report{alone, open, open}, 3, true},
		"one after another":   {[]sealtest.Report{alone, alone}, 1, true},
		"one reached another": {[]sealtest.Report{goodReport("none"), reached}, 2, false},
	} {
		s := summary{Parallel: test.parallel}
		for i, report := range test.reports {
			p := planned{report.Leak, i + 1}
			s.Labs = append(s.Labs, outcome{planned: p, report: &report,
				problem: p.judge(report, &labfile.Lab{Machines: map[string]labfile.Machine{"ai": {}}})})
		}
		if err := s.problem(); (err == nil) != test.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLiveLabs(t *testing.T) {
	var live liveLabs
	name := func(n *sealtest.Neighbour) string {
		if n == nil {
			return "nobody"
		}
		return fmt.Sprint(n.Address)
	}
	live.add("none-1", sealtest.Neighbour{Address: netip.MustParseAddr("10.20.1.4")})
	if got := name(live.other("none-1")); got != "nobody" {
		t.Errorf("a lab alone may try %s", got)
	}
	live.add("none-2", sealtest.Neighbour{Address: netip.MustParseAddr("10.20.2.4")})
	live.add("none-3", sealtest.Neighbour{Address: netip.MustParseAddr("10.20.3.4")})
	if got := name(live.other("none-3")) + " " + name(live.other("none-1")); got != "10.20.2.4 10.20.3.4" {
		t.Errorf("got %s", got)
	}
	live.remove("none-3")
	if got := name(live.other("none-1")); got != "10.20.2.4" {
		t.Errorf("a lab that is gone is still offered: %s", got)
	}
}
