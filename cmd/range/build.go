package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/itayporezky/no-way-out/internal/guest"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// spare is how long the login must outlast a build and its test, to delete the lab
const spare = 5 * time.Minute

// errUnfinished is the problem of every lab until it is over. So it is what the summary says
// if 'range' gets killed.
var errUnfinished = errors.New("the run ended before this lab was over")

// order is what the user wants built.
type order struct {
	file      string
	expiresIn time.Duration // 0 means as long as the lab file says
	labs      []planned
	parallel  int  // the most labs at the same time
	keep      bool // keep a lab if the test finds no path
}

// planned is one lab that does not exist yet.
type planned struct {
	leak   string // a hole to make on purpose, or "none"
	number int    // tells labs with the same leak apart
}

func (p planned) name() string { return fmt.Sprintf("%s-%d", p.leak, p.number) }

// mayKeep decides if a lab stays. One with a leak never does, whatever its report says:
// nobody may ever work in it.
func mayKeep(keep bool, leak string, result verdict.Overall) bool {
	return keep && leak == "none" && result == verdict.Ready
}

// mostLabs is how many labs with so many machines can be tested at once: each machine needs
// a connection of its own, and there is one slot for each lab.
func mostLabs(machines int) int {
	return min(lock.Slots, guest.MostTunnels/machines)
}

// build builds labs, looks for ways out of them, and deletes them unless they may be kept.
// It fails if one test did not end the way it should: "ready", or with the leak found.
func build(ctx context.Context, o order) error {
	settings, err := labfile.Load(o.file)
	if err != nil {
		return inputError{err}
	}
	expiry := settings.ExpiresAfter
	if o.expiresIn > expiry {
		return badInput("-expires-in can only shorten the lab, and %s says %s", o.file, expiry)
	}
	if o.expiresIn > 0 {
		expiry = o.expiresIn
	}
	if most := mostLabs(len(settings.Machines)); o.parallel > most {
		if len(o.labs) > most {
			log("at most %d labs at once, because each has %d machines and the tunnel endpoint allows few connections",
				most, len(settings.Machines))
		}
		o.parallel = most
	}
	s, err := openSession(ctx, true)
	if err != nil {
		return err
	}
	b := &batch{settings: settings, expiry: expiry, loginEnds: s.ends, order: o}
	if err := b.loginLasts(b.newLab()); err != nil {
		return err
	}
	// Before a lab exists, because whatever is missing here would waste minutes
	t, err := newTester(ctx, s, settings)
	if err != nil {
		return err
	}
	b.open = t.open
	if err := t.checkListener(ctx); err != nil {
		for _, p := range o.labs {
			if p.leak != "none" {
				return fmt.Errorf("%w. Without it nobody can see if a leak is really open, so nothing was built", err)
			}
		}
		log("WARNING: %v. Without it a lab can only end as inconclusive", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	log("Ctrl-C is safe: it lets running OpenTofu steps finish, then deletes every lab")
	defer context.AfterFunc(ctx, func() {
		log("stopping: running steps end first, which can take minutes, and then every lab is deleted")
	})()
	if o.keep {
		return b.create(ctx)
	}
	return b.test(ctx, s.repo)
}

// create is for the one lab of 'range create'. It is no test run, so it has no summary.
func (b *batch) create(ctx context.Context) error {
	b.save = func([]outcome) error { return nil }
	outcomes, err := b.run(ctx)
	if err != nil {
		return err
	}
	return outcomes[0].problem
}

// test runs all labs, keeps the summary in the folder runs up to date, and shows it.
func (b *batch) test(ctx context.Context, repo string) error {
	started := time.Now()
	sum := summary{Started: started.UTC().Truncate(time.Second), Parallel: min(b.parallel, len(b.labs))}
	b.save = func(labs []outcome) error {
		sum.Labs = labs
		return sum.save(repo)
	}
	outcomes, err := b.run(ctx)
	if err != nil {
		return err
	}
	sum.Finished, sum.took = true, time.Since(started)
	if len(outcomes) > 1 {
		sum.print(os.Stdout)
	}
	if err := b.save(outcomes); err != nil {
		return errors.Join(sum.problem(), err)
	}
	log("the summary is in %s", sum.path(repo))
	if len(outcomes) == 1 {
		return outcomes[0].problem
	}
	return sum.problem()
}

// batch is what the labs of one run have in common.
type batch struct {
	order
	settings  *labfile.Lab
	expiry    time.Duration
	loginEnds time.Time
	// open prepares one lab. It is AWS for real, or a fake in tests.
	open func(ctx context.Context, p planned, lab lifecycle.Lab, log logger) (*site, error)
	// save writes down how far all labs are
	save func([]outcome) error
}

// site is where one lab will be built.
type site struct {
	steps lifecycle.Steps
	dir   string // for its files
	test  func(context.Context) sealtest.Report
	close func()
}

// outcome is how one lab ended.
type outcome struct {
	planned
	labID   string
	report  *sealtest.Report // nil if the lab was never tested
	took    time.Duration
	problem error // nil if everything went as it should
}

// run builds and tests all labs, at most b.parallel at the same time. One that fails is an
// outcome like any other, so it never stops the rest.
//
// It saves the plan before the first lab exists, and again after every test and every lab.
// So a lab that was never built, or a run that was killed, cannot drop out of the results.
func (b *batch) run(ctx context.Context) ([]outcome, error) {
	outcomes := make([]outcome, len(b.labs))
	for i, p := range b.labs {
		outcomes[i] = outcome{planned: p, problem: errUnfinished}
	}
	if err := b.save(outcomes); err != nil {
		return nil, fmt.Errorf("save the plan, so nothing was built: %w", err)
	}
	var mu sync.Mutex
	note := func(i int, o outcome) {
		mu.Lock()
		defer mu.Unlock()
		outcomes[i] = o
		if err := b.save(outcomes); err != nil {
			log("WARNING: the summary is not up to date: %v", err)
		}
	}

	places := make(chan struct{}, b.parallel)
	var wait sync.WaitGroup
	for i, p := range b.labs {
		places <- struct{}{} // waits until a lab is over, if all places are taken
		wait.Go(func() {
			defer func() { <-places }()
			started := time.Now()
			o := b.one(ctx, p, func(o outcome) { note(i, o) })
			o.took = time.Since(started)
			note(i, o)
		})
	}
	wait.Wait()
	return outcomes, nil
}

// one takes one lab from its start to its end. It calls tested when the test is done and the
// lab still exists.
func (b *batch) one(ctx context.Context, p planned, tested func(outcome)) outcome {
	log := named(p.name())
	if b.keep {
		log = named("") // 'range create' makes only one
	}
	result := outcome{planned: p}
	fail := func(err error) outcome {
		result.problem = err
		if len(b.labs) > 1 { // otherwise main prints it
			log("FAILED: %v", err)
		}
		return result
	}
	if ctx.Err() != nil {
		return fail(errors.New("stopped before it was built"))
	}
	lab := b.newLab()
	if err := b.loginLasts(lab); err != nil {
		return fail(err) // it had to wait for a place, and meanwhile the login got too old
	}
	result.labID = lab.ID
	at, err := b.open(ctx, p, lab, log)
	if err != nil {
		return fail(err)
	}
	defer at.close()

	log("lab %s, files in %s", lab.ID, at.dir)
	runner := lifecycle.Runner{Steps: at.steps, Log: log}
	if !b.keep {
		runner.SlotUntil = b.slotUntil(lab)
	}
	started := time.Now()
	if err := runner.Create(ctx, lab); err != nil {
		return fail(err)
	}
	built := time.Since(started)

	var testEnd time.Time
	err = runner.Test(ctx, lab, func(ctx context.Context) (bool, error) {
		report := at.test(ctx)
		testEnd = time.Now()
		report.Number = p.number
		report.Steps = append([]sealtest.Step{sealtest.NewStep("build", built)}, report.Steps...)
		result.report = &report
		if len(b.labs) == 1 {
			report.Print(os.Stdout)
		} else {
			log("%s", report.Conclusion())
		}
		path, err := report.Save(at.dir)
		if err != nil {
			return false, fmt.Errorf("save the report: %w", err)
		}
		log("the report is in %s", path)
		tested(outcome{planned: p, labID: lab.ID, report: &report, problem: errUnfinished})
		return mayKeep(b.keep, p.leak, report.Overall), nil
	})
	if err != nil {
		return fail(err)
	}
	if mayKeep(b.keep, p.leak, result.report.Overall) {
		log("lab %s is up until %s", lab.ID, clock(lab.ExpiresAt))
		return result
	}
	// Once more, now that the last time is known
	result.report.Steps = append(result.report.Steps, sealtest.NewStep("delete", time.Since(testEnd)))
	if _, err := result.report.Save(at.dir); err != nil {
		return fail(fmt.Errorf("save the report: %w", err))
	}
	if err := p.judge(*result.report, b.settings); err != nil {
		return fail(err)
	}
	log("the test ended as it should, and the lab was deleted")
	return result
}

func (b *batch) newLab() lifecycle.Lab {
	now := time.Now()
	return lifecycle.Lab{ID: newLabID(b.settings.Name, now), ExpiresAt: now.Add(b.expiry).UTC().Truncate(time.Second)}
}

// latestStart is when a build must begin, or the AWS login could end before the lab is
// deleted again.
func (b *batch) latestStart(lab lifecycle.Lab) time.Time {
	return b.loginEnds.Add(-lifecycle.TofuLimit(lab) - sealtest.Limit - spare)
}

func (b *batch) loginLasts(lab lifecycle.Lab) error {
	if time.Now().After(b.latestStart(lab)) {
		return fmt.Errorf("the AWS login ends in %s, which is too early, so this lab was not built. "+
			"Forget it with 'rm -r ~/.aws/cli/cache', then log in again", time.Until(b.loginEnds).Round(time.Minute))
	}
	return nil
}

// slotUntil is how long a lab may wait for a slot, if labs outside this run have some. Other
// labs of this run end within minutes, so waiting a third of its life is enough, and leaves
// the rest for the build and the test.
func (b *batch) slotUntil(lab lifecycle.Lab) time.Time {
	until := time.Now().Add(b.expiry / 3)
	if latest := b.latestStart(lab); latest.Before(until) {
		return latest
	}
	return until
}

// judge says why a deleted lab did not end the way it should, or nil.
func (p planned) judge(report sealtest.Report, lab *labfile.Lab) error {
	if report.OtherLab() == verdict.Leak {
		return errors.New("this lab reached the hub or another lab. No planted leak does that")
	}
	if p.leak != "none" {
		if missing := leaks[p.leak].missing(report, lab); len(missing) > 0 {
			return fmt.Errorf("the test ended as %s, but the leak %s was not noticed by %s",
				report.Overall, p.leak, strings.Join(missing, ", "))
		}
		return nil
	}
	if report.Overall != verdict.Ready {
		return fmt.Errorf("the test ended as %s and not as ready", report.Overall)
	}
	return nil
}
