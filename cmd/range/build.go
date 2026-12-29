package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

const (
	// spare is how long the login must outlast a build and its test, to delete the lab
	spare = 5 * time.Minute

	// mostLabs can exist at once. docs/parallel.md says why.
	mostLabs = lock.Slots
)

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
	started := time.Now()
	outcomes := b.run(ctx)
	if len(outcomes) == 1 {
		return outcomes[0].problem
	}
	sum := summary{Started: started.UTC().Truncate(time.Second), Parallel: o.parallel, took: time.Since(started), Labs: outcomes}
	sum.print(os.Stdout)
	if err := sum.save(s.repo); err != nil {
		return err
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
func (b *batch) run(ctx context.Context) []outcome {
	outcomes := make([]outcome, len(b.labs))
	places := make(chan struct{}, b.parallel)
	var wait sync.WaitGroup
	for i, p := range b.labs {
		places <- struct{}{} // waits until a lab is over, if all places are taken
		wait.Go(func() {
			defer func() { <-places }()
			started := time.Now()
			outcomes[i] = b.one(ctx, p)
			outcomes[i].took = time.Since(started)
		})
	}
	wait.Wait()
	return outcomes
}

// one takes one lab from its start to its end.
func (b *batch) one(ctx context.Context, p planned) outcome {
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
	started := time.Now()
	if err := runner.Create(ctx, lab); err != nil {
		return fail(err)
	}
	built := time.Since(started)

	var tested time.Time
	err = runner.Test(ctx, lab, func(ctx context.Context) (bool, error) {
		report := at.test(ctx)
		tested = time.Now()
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
	result.report.Steps = append(result.report.Steps, sealtest.NewStep("delete", time.Since(tested)))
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

// loginLasts fails if the AWS login could end before this lab is deleted again.
func (b *batch) loginLasts(lab lifecycle.Lab) error {
	if left := time.Until(b.loginEnds); left < lifecycle.TofuLimit(lab)+sealtest.Limit+spare {
		return fmt.Errorf("the AWS login ends in %s, which is too early, so this lab was not built. "+
			"Forget it with 'rm -r ~/.aws/cli/cache', then log in again", left.Round(time.Minute))
	}
	return nil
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
