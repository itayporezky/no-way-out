package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/itayporezky/no-way-out/internal/audit"
	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sweep"
)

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
