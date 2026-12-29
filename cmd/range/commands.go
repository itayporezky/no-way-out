package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/itayporezky/no-way-out/internal/audit"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sweep"
)

// spare is how long the login must outlast a build, to delete the lab if it fails
const spare = 5 * time.Minute

func create(ctx context.Context, file string, expiresIn time.Duration) error {
	settings, err := labfile.Load(file)
	if err != nil {
		return inputError{err}
	}
	expiry := settings.ExpiresAfter
	if expiresIn > expiry {
		return badInput("-expires-in can only shorten the lab, and %s says %s", file, expiry)
	}
	if expiresIn > 0 {
		expiry = expiresIn
	}
	s, err := openSession(ctx, true)
	if err != nil {
		return err
	}

	now := time.Now()
	lab := lifecycle.Lab{ID: newLabID(settings.Name, now), ExpiresAt: now.Add(expiry).UTC().Truncate(time.Second)}
	if left := time.Until(s.ends); left < lifecycle.TofuLimit(lab)+spare {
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
	if err := tofu.WriteSettings(tfvars); err != nil {
		return err
	}

	log("lab %s, files in %s", lab.ID, tofu.Dir)
	log("Ctrl-C is safe: it lets a running OpenTofu step finish, then deletes the lab")
	defer context.AfterFunc(ctx, func() {
		log("stopping: the running step ends first, which can take minutes, and then the lab is deleted")
	})()
	if err := (lifecycle.Runner{Steps: steps{s, tofu}, Log: log}).Create(ctx, lab); err != nil {
		return err
	}

	log("lab %s is up until %s. Its machines:", lab.ID, clock(lab.ExpiresAt))
	machines, err := tofu.Machines()
	if err != nil {
		return fmt.Errorf("the lab is up, but reading its machines failed: %w", err)
	}
	fmt.Printf("%s\n", machines)
	log("NOT TESTED YET: nothing has looked for a way out of this lab")
	return nil
}

// deleteLab does not catch Ctrl-C. Being killed is safe at any point: a running
// OpenTofu goes on without us, and the timer stops only after everything is gone.
func deleteLab(ctx context.Context, labID string) error {
	s, err := openSession(ctx, true)
	if err != nil {
		return err
	}
	current, err := lock.Read(ctx, s.s3, s.buckets.Data)
	if err != nil {
		return err
	}
	if labID == "" {
		if current == nil {
			return noActiveLab(ctx, s)
		}
		labID = current.LabID
	}
	lab := lifecycle.Lab{ID: labID}
	if current != nil && current.LabID == labID {
		lab.ExpiresAt = current.ExpiresAt
	}
	tofu, err := lifecycle.OpenTofu(s.repo, s.buckets.State, labID)
	if err != nil {
		return err
	}
	return lifecycle.Runner{Steps: steps{s, tofu}, Log: log}.Delete(ctx, lab, tofu.Built())
}

// noActiveLab fails if something of a lab exists without a lock. Else 'range delete'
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
	return errors.New("no lab has the lock, but these things of a lab exist. Name the lab: 'range delete LAB_ID'")
}

func status(ctx context.Context) error {
	s, err := openSession(ctx, false)
	if err != nil {
		return err
	}
	current, err := lock.Read(ctx, s.s3, s.buckets.Data)
	if err != nil {
		return err
	}
	switch {
	case current == nil:
		fmt.Println("no active lab")
	case time.Now().Before(current.ExpiresAt):
		fmt.Printf("lab %s, %s left\n", current.LabID, time.Until(current.ExpiresAt).Round(time.Second))
	default:
		fmt.Printf("lab %s, expired %s ago\n", current.LabID, time.Since(current.ExpiresAt).Round(time.Second))
	}
	ours, err := sweep.ListProject(ctx, s.ec2)
	if err != nil {
		return err
	}
	show(ours)
	return nil
}

func runAudit(ctx context.Context, save bool) error {
	s, err := openSession(ctx, false)
	if err != nil {
		return err
	}
	current, err := lock.Read(ctx, s.s3, s.buckets.Data)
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
		if current != nil || len(audit.Unexpected(ours, nil, nil, "")) > 0 {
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
	activeLab, late := "", 0
	if current != nil {
		if time.Now().Before(current.ExpiresAt) {
			activeLab = current.LabID
		} else {
			late = 1
			fmt.Printf("unexpected: lab %s still holds the lock, but expired at %s\n", current.LabID, clock(current.ExpiresAt))
		}
	}
	unexpected := audit.Unexpected(ours, others, baseline, activeLab)
	show(unexpected)
	if n := len(unexpected) + late; n > 0 {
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
		fmt.Printf("  %-26s %-24s %s\n", r.Type, r.ID, owner)
	}
}
