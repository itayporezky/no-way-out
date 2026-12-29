package main

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sweep"
)

// nuke deletes all labs, image builds and images of this project without OpenTofu. It leaves the
// timers alone: they find nothing, or finish what this could not.
func nuke(ctx context.Context, yes bool) error {
	s, err := openSession(ctx, yes)
	if err != nil {
		return err
	}
	ours, err := s.labsAndImages(ctx)
	if err != nil {
		return err
	}
	show(ours)
	if !yes {
		fmt.Printf("%d things of ours, and nothing was deleted. 'range nuke yes' deletes them\n", len(ours))
		return nil
	}

	// One failure must not stop the rest
	var failed []error

	// Machines of all labs first, because only they cost real money
	for _, id := range ids(ours, "instance") {
		log("deleting machine %s", id)
		_, err := s.ec2.TerminateInstances(ctx, &ec2.TerminateInstancesInput{InstanceIds: []string{id}})
		failed = append(failed, err)
	}

	labs := map[string]bool{}
	for _, resource := range ours {
		if resource.LabID != "" {
			labs[resource.LabID] = true
		}
	}
	taken, err := lock.List(ctx, s.s3, s.buckets.Data)
	failed = append(failed, err)
	for _, holder := range taken {
		labs[holder.LabID] = true
	}
	// All at once, because each one waits for minutes
	results := make(chan error)
	for labID := range labs {
		go func() { results <- s.nukeLab(ctx, labID) }()
	}
	for range labs {
		failed = append(failed, <-results)
	}

	log("deleting what image builds left behind")
	failed = append(failed, lifecycle.Runner{Log: log}.Repeat(func() ([]sweep.Resource, error) {
		return sweep.DeleteImageBuild(ctx, s.ec2)
	}))
	failed = append(failed, s.deleteImages(ctx, ours))

	left, err := s.labsAndImages(ctx)
	if err != nil {
		return errors.Join(append(failed, err)...)
	}
	if len(left) > 0 {
		fmt.Println("still there:")
		show(left)
		failed = append(failed, fmt.Errorf("%d things are left. Try once more, then delete them by hand", len(left)))
	} else {
		log("nothing of ours is left in the layers lab and image")
	}
	return errors.Join(failed...)
}

func (s *session) nukeLab(ctx context.Context, labID string) error {
	runner := lifecycle.Runner{Steps: steps{session: s}, Log: func(format string, args ...any) {
		log("%s: %s", labID, fmt.Sprintf(format, args...))
	}}
	runner.Log("deleting this lab")
	busy, err := lifecycle.Hold(labID)
	if errors.Is(err, lifecycle.ErrBusy) {
		// OpenTofu may create more after we looked, so this lab must keep its slot
		return errors.Join(
			runner.Repeat(func() ([]sweep.Resource, error) { return sweep.Delete(ctx, s.ec2, labID) }),
			fmt.Errorf("lab %s may get new things, so its slot stays taken and its timer goes on: %w", labID, err))
	}
	if err == nil {
		defer func() { _ = busy.Close() }()
	}
	// Without an end time, Delete skips OpenTofu and keeps the timer
	return runner.Delete(ctx, lifecycle.Lab{ID: labID}, false)
}

// labsAndImages leaves out other layers, which are not nuke's to delete.
func (s *session) labsAndImages(ctx context.Context) ([]sweep.Resource, error) {
	ours, err := sweep.ListProject(ctx, s.ec2)
	return slices.DeleteFunc(ours, func(r sweep.Resource) bool { return r.Layer != "lab" && r.Layer != "image" }), err
}

func (s *session) deleteImages(ctx context.Context, ours []sweep.Resource) error {
	var failed []error
	for _, id := range ids(ours, "image") {
		log("deleting image %s and its snapshot", id)
		_, err := s.ec2.DeregisterImage(ctx, &ec2.DeregisterImageInput{
			ImageId: &id, DeleteAssociatedSnapshots: aws.Bool(true),
		})
		failed = append(failed, err)
	}
	// Look again: what is left now has lost its image, maybe in an earlier try
	rest, err := s.labsAndImages(ctx)
	failed = append(failed, err)
	for _, id := range ids(rest, "snapshot") {
		log("deleting snapshot %s", id)
		_, err := s.ec2.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{SnapshotId: &id})
		failed = append(failed, err)
	}
	return errors.Join(failed...)
}

func ids(resources []sweep.Resource, kind string) []string {
	var ids []string
	for _, resource := range resources {
		if resource.Type == kind {
			ids = append(ids, resource.ID)
		}
	}
	return ids
}
