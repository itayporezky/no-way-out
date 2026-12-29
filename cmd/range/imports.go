package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/itayporezky/no-way-out/internal/awscheck"
	"github.com/itayporezky/no-way-out/internal/guest"
	"github.com/itayporezky/no-way-out/internal/imports"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/place"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// Why the imports ended, if it was not Ctrl-C.
var (
	errLabGone    = errors.New("the lab is gone")
	errLoginEnded = errors.New("the login has ended. Log in again and start the same command: it goes on where it was")
)

// importPackages is the command 'range imports LAB_ID'. It brings packages into a lab until
// Ctrl-C, the end of the lab, or the end of the login. docs/packages.md has the design.
func importPackages(ctx context.Context, labID string) error {
	s, err := openSession(ctx, true)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.repo, "runs", labID)
	lab, err := importable(dir, labID)
	if err != nil {
		return err
	}
	slot, err := slotOf(ctx, s.s3, s.buckets.Data, labID)
	if err != nil {
		return err
	}
	if slot == nil || time.Now().After(slot.ExpiresAt) {
		return fmt.Errorf("lab %s does not exist any more", labID)
	}
	book, err := findHub(ctx)
	if err != nil {
		return err
	}
	// The report can be an hour old, so ask AWS again before anything goes in
	settings, machines := awscheck.Check(ctx, s.ec2, book, labID, lock.Addresses(slot.Slot), lab)
	if err := allAsExpected(settings); err != nil {
		return err
	}
	log("the lab's settings are still right")
	server := slices.IndexFunc(machines, func(m awscheck.Machine) bool { return m.Name == labfile.PackagesMachine })
	if server < 0 {
		return errors.New("AWS does not show the package server")
	}

	loggedIn := time.Now()
	login, err := guest.NewLogin(ctx, "range", guest.NewEndpoint(book.EndpointID, 1), s.keys)
	if err != nil {
		return err
	}
	defer func() { _ = login.Close() }()
	worker, err := newWorker(dir, machines[server].PrivateIP, lab, login)
	if err != nil {
		return err
	}

	end, why := endOf(slot.ExpiresAt, s.ends, loggedIn.Add(guest.Lasts))
	limited, cancel := context.WithDeadlineCause(ctx, end, why)
	defer cancel()
	log("preparing the container with pip and the list of PyPI's names, which is slow only the first time")
	if err = worker.Prepare(limited); err == nil {
		log("waiting for requests from %s, until %s. Ctrl-C stops", labID, clock(end))
		err = worker.Run(limited)
	}
	return ending(limited, err, func(ctx context.Context) (bool, error) {
		slot, err := slotOf(ctx, s.s3, s.buckets.Data, labID)
		return slot == nil, err
	})
}

// newWorker connects the worker with the lab's package server and with what the user sees.
func newWorker(dir, address string, lab *labfile.Lab, login *guest.Login) (*imports.Worker, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	return &imports.Worker{
		Dir: dir, Cache: filepath.Join(cache, "no-way-out/packages"),
		Limits: *lab.Imports, Sources: imports.Public,
		Address: address, Shell: login, Place: place.Machine{Login: login, Address: address}.Place,
		Decided: func(d imports.Decision) { log("%-20s  %s  (%d seconds)", d.Name, d.Reason, d.Seconds) },
		Log:     log,
	}, nil
}

// importable reads what 'range create' saved about a lab, and refuses every lab that our own
// test did not find ready. One with a leak made on purpose is never ready for this.
func importable(dir, labID string) (*labfile.Lab, error) {
	var report sealtest.Report
	var lab labfile.Lab
	for name, into := range map[string]any{"report.json": &report, "lab.json": &lab} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("imports need a lab that 'range create' built and tested on this computer: %w", err)
		}
		if err := json.Unmarshal(data, into); err != nil {
			return nil, fmt.Errorf("read %s of %s: %w", name, labID, err)
		}
	}
	switch {
	case report.LabID != labID:
		return nil, fmt.Errorf("the report in %s is about another lab, %q", dir, report.LabID)
	case report.Leak != "none":
		return nil, fmt.Errorf("lab %s has the leak %q, on purpose", labID, report.Leak)
	case report.Overall != verdict.Ready:
		return nil, fmt.Errorf("the test of lab %s ended as %q and not as ready", labID, report.Overall)
	case lab.Imports == nil:
		return nil, fmt.Errorf("lab %s has no package server: its lab file has no 'packages' and 'imports'", labID)
	}
	return &lab, nil
}

// saveLab keeps the lab as it is built, because the lab file can change later.
func saveLab(dir string, lab *labfile.Lab) error {
	data, err := json.Marshal(lab)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "lab.json"), data, 0o600)
}

// slotOf returns the slot that a lab has, or nil.
func slotOf(ctx context.Context, client lock.S3, bucket, labID string) (*lock.Lock, error) {
	taken, err := lock.List(ctx, client, bucket)
	if err != nil {
		return nil, err
	}
	for _, slot := range taken {
		if slot.LabID == labID {
			return &slot, nil
		}
	}
	return nil, nil
}

func allAsExpected(settings []verdict.Setting) error {
	var problems []string
	for _, s := range settings {
		if s.Status != verdict.AsExpected {
			problems = append(problems, fmt.Sprintf("%s (%s): %s", s.Name, s.Status, s.Detail))
		}
	}
	if len(problems) > 0 {
		return errors.New("the settings of this lab are not right any more, so nothing goes in: " + strings.Join(problems, "; "))
	}
	return nil
}

// endOf returns when the imports must end, and why: the first of the lab's end, the end of
// the AWS keys and the end of the SSH login.
func endOf(lab, keys, login time.Time) (time.Time, error) {
	first := keys
	if login.Before(first) {
		first = login
	}
	if first.Before(lab) {
		return first, errLoginEnded
	}
	return lab, errLabGone
}

// ending says how the imports ended. ctx is the one with the deadline, and err is what the
// worker returned. Ctrl-C and the end of the lab are no failures.
func ending(ctx context.Context, err error, gone func(context.Context) (bool, error)) error {
	if ctx.Err() == nil && errors.Is(err, imports.ErrNoAnswer) {
		err = whySilent(ctx, err, gone)
	}
	if ctx.Err() != nil {
		err = context.Cause(ctx) // whatever broke while we were stopping is a result of that
	}
	switch {
	case errors.Is(err, errLabGone):
		log("%v", errLabGone)
		return nil
	case ctx.Err() == nil || errors.Is(err, errLoginEnded):
		return err
	}
	log("stopped. The lab is still up")
	return nil
}

// deleting is how long a lab can take from its last answer until its slot is free: 'range
// delete' takes the machines first and frees the slot last.
const deleting = 5 * time.Minute

// whySilent returns errLabGone if the lab is being deleted, or else the silence itself.
func whySilent(ctx context.Context, silence error, gone func(context.Context) (bool, error)) error {
	log("the package server does not answer. Looking for up to %s if the lab is being deleted", deleting)
	ctx, cancel := context.WithTimeout(ctx, deleting)
	defer cancel()
	for {
		isGone, err := gone(ctx)
		if isGone && err == nil {
			return errLabGone
		}
		select {
		case <-time.After(10 * time.Second):
		case <-ctx.Done():
			return errors.Join(silence, err)
		}
	}
}
