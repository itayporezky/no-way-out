package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/itayporezky/no-way-out/internal/audit"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/sweep"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// spare is how long the login must outlast a build and its test, to delete the lab
const spare = 5 * time.Minute

// order is what the user wants built.
type order struct {
	file      string
	expiresIn time.Duration // 0 means as long as the lab file says
	leak      string        // a hole to make on purpose, or "" for none
	keep      bool          // keep the lab if the test finds no path
}

// mayKeep decides if a lab stays. One with a leak never does, whatever its report says:
// nobody may ever work in it.
func (o order) mayKeep(result verdict.Overall) bool {
	return o.keep && o.leak == "" && result == verdict.Ready
}

// build builds a lab, looks for ways out of it, and deletes it unless it may be kept. It
// fails if the test did not end the way it should: "ready", or with the leak found.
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
	// Before the lab exists, because whatever is missing here would waste ten minutes
	t, err := newTester(ctx, s)
	if err != nil {
		return err
	}
	defer t.close()
	if err := t.checkListener(ctx); err != nil {
		if o.leak != "" {
			return fmt.Errorf("%w. Without it nobody can see if a leak is really open, so nothing was built", err)
		}
		log("WARNING: %v. Without it this lab can only end as inconclusive", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	now := time.Now()
	lab := lifecycle.Lab{ID: newLabID(settings.Name, now), ExpiresAt: now.Add(expiry).UTC().Truncate(time.Second)}
	if left := time.Until(s.ends); left < lifecycle.TofuLimit(lab)+sealtest.Limit+spare {
		return fmt.Errorf("the AWS login ends in %s, which is too early. "+
			"Forget it with 'rm -r ~/.aws/cli/cache', then log in again", left.Round(time.Minute))
	}
	tfvars, err := settings.TFVars(lab.ID, lab.ExpiresAt)
	if err != nil {
		return err
	}
	tofu, err := lifecycle.OpenTofu(s.repo, s.buckets.State, lab.ID)
	if err != nil {
		return err
	}
	tofu.Leak = o.leak
	if err := tofu.WriteSettings(tfvars); err != nil {
		return err
	}

	log("lab %s, files in %s", lab.ID, tofu.Dir)
	log("Ctrl-C is safe: it lets a running OpenTofu step finish, then deletes the lab")
	defer context.AfterFunc(ctx, func() {
		log("stopping: the running step ends first, which can take minutes, and then the lab is deleted")
	})()
	runner := lifecycle.Runner{Steps: steps{s, tofu}, Log: log}
	if err := runner.Create(ctx, lab); err != nil {
		return err
	}

	var report sealtest.Report
	if err := runner.Test(ctx, lab, func(ctx context.Context) (bool, error) {
		var err error
		report, err = t.run(ctx, settings, tofu)
		return o.mayKeep(report.Overall), err
	}); err != nil {
		return err
	}

	switch {
	case o.leak != "":
		if missing := leaks[o.leak].missing(report, settings); len(missing) > 0 {
			return fmt.Errorf("the lab was deleted. Its test ended as %s, but the leak %s was not noticed by %s",
				report.Overall, o.leak, strings.Join(missing, ", "))
		}
		log("the test found the leak %s, as it should, and the lab was deleted", o.leak)
	case report.Overall != verdict.Ready:
		return fmt.Errorf("the lab was deleted, because its test ended as %s and not as ready", report.Overall)
	case o.keep:
		log("lab %s is up until %s", lab.ID, clock(lab.ExpiresAt))
	default:
		log("the test ended as ready, as it should, and the lab was deleted")
	}
	return nil
}

// deleteLab does not catch Ctrl-C. Being killed is safe at any point: a running
// OpenTofu goes on without us, and the timer stops only after everything is gone.
func deleteLab(ctx context.Context, labID string) error {
	s, err := openSession(ctx, true)
	if err != nil {
		return err
	}
	taken, err := lock.List(ctx, s.s3, s.buckets.Data)
	if err != nil {
		return err
	}
	if labID == "" {
		switch len(taken) {
		case 0:
			return noActiveLab(ctx, s)
		case 1:
			labID = taken[0].LabID
		default:
			showSlots(taken)
			return badInput("there are %d labs. Name the one to delete: 'range delete LAB_ID'", len(taken))
		}
	}
	lab := lifecycle.Lab{ID: labID}
	for _, holder := range taken {
		if holder.LabID == labID {
			lab.ExpiresAt, lab.Slot = holder.ExpiresAt, holder.Slot
		}
	}
	tofu, err := lifecycle.OpenTofu(s.repo, s.buckets.State, labID)
	if err != nil {
		return err
	}
	return lifecycle.Runner{Steps: steps{s, tofu}, Log: log}.Delete(ctx, lab, tofu.Built())
}

// noActiveLab fails if something of a lab exists without a slot. Else 'range delete'
// would look like a success while machines still run.
func noActiveLab(ctx context.Context, s *session) error {
	ours, err := sweep.ListProject(ctx, s.ec2)
	if err != nil {
		return err
	}
	left := slices.DeleteFunc(ours, func(r sweep.Resource) bool { return r.Layer != "lab" })
	if len(left) == 0 {
		log("no active lab")
		return nil
	}
	show(left)
	return errors.New("no lab has a slot, but these things of a lab exist. Name the lab: 'range delete LAB_ID'")
}

func status(ctx context.Context) error {
	s, err := openSession(ctx, false)
	if err != nil {
		return err
	}
	taken, err := lock.List(ctx, s.s3, s.buckets.Data)
	if err != nil {
		return err
	}
	showSlots(taken)
	ours, err := sweep.ListProject(ctx, s.ec2)
	if err != nil {
		return err
	}
	show(ours)
	return nil
}

// showSlots prints one line for each lab, or says that there is none.
func showSlots(taken []lock.Lock) {
	if len(taken) == 0 {
		fmt.Println("no active lab")
	}
	for _, lab := range taken {
		left := time.Until(lab.ExpiresAt).Round(time.Second).String() + " left"
		if ago := time.Since(lab.ExpiresAt); ago > 0 {
			left = "expired " + ago.Round(time.Second).String() + " ago"
		}
		fmt.Printf("slot %d  lab %s  %s\n", lab.Slot, lab.LabID, left)
	}
}

func runAudit(ctx context.Context, save bool) error {
	s, err := openSession(ctx, false)
	if err != nil {
		return err
	}
	taken, err := lock.List(ctx, s.s3, s.buckets.Data)
	if err != nil {
		return err
	}
	ours, err := sweep.ListProject(ctx, s.ec2)
	if err != nil {
		return err
	}
	others, err := sweep.ListOthers(ctx, s.ec2)
	if err != nil {
		return err
	}

	if save {
		// Otherwise a leftover would count as normal from now on
		if len(taken) > 0 || len(audit.Unexpected(ours, nil, nil, nil)) > 0 {
			return errors.New("a lab or a leftover exists. See 'range status', and delete it first")
		}
		if err := audit.SaveBaseline(ctx, s.s3, s.buckets.Data, others); err != nil {
			return fmt.Errorf("save the baseline: %w", err)
		}
		fmt.Printf("saved a baseline of %d things that are not ours:\n", len(others))
		show(others)
		return nil
	}

	baseline, err := audit.LoadBaseline(ctx, s.s3, s.buckets.Data)
	if err != nil {
		return err
	}
	var activeLabs []string
	for _, holder := range taken {
		if time.Now().Before(holder.ExpiresAt) {
			activeLabs = append(activeLabs, holder.LabID)
		} else {
			fmt.Printf("unexpected: lab %s still has slot %d, but expired at %s\n", holder.LabID, holder.Slot, clock(holder.ExpiresAt))
		}
	}
	unexpected := audit.Unexpected(ours, others, baseline, activeLabs)
	show(unexpected)
	if n := len(unexpected) + len(taken) - len(activeLabs); n > 0 {
		return fmt.Errorf("%d unexpected", n)
	}
	fmt.Println("nothing unexpected in EC2 in", region)
	return nil
}

func show(resources []sweep.Resource) {
	for _, r := range resources {
		owner := "without our layer tag"
		if r.Layer != "" {
			owner = "layer " + r.Layer
		}
		if r.LabID != "" {
			owner = "lab " + r.LabID
		}
		if r.ListenerLeftOn() {
			owner += ", on since " + r.RunningSince.Local().Format(time.DateTime) + ". Stop it with 'just listener-off'"
		}
		fmt.Printf("  %-26s %-24s %s\n", r.Type, r.ID, owner)
	}
}
