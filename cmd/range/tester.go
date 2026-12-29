package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/itayporezky/no-way-out/internal/analyzer"
	"github.com/itayporezky/no-way-out/internal/awscheck"
	"github.com/itayporezky/no-way-out/internal/guest"
	"github.com/itayporezky/no-way-out/internal/hub"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// tester has what package sealtest needs from this computer and from AWS.
type tester struct {
	*session
	probe    []byte
	listener sealtest.Listener
	laptop   sealtest.Laptop
	// Two logins, because a certificate for lab machines must not open the listener
	guest, witness *guest.Login
}

func newTester(ctx context.Context, s *session) (*tester, error) {
	t := &tester{session: s}
	var err error
	if t.probe, err = os.ReadFile(filepath.Join(s.repo, "bin/probe")); err != nil {
		return nil, fmt.Errorf("the probe is missing, run 'just build': %w", err)
	}
	if t.listener, err = findListener(ctx); err != nil {
		log("WARNING: %v", err)
	}
	t.laptop = sealtest.Laptop{Listener: t.listener, DNS: sealtest.PublicDNS, Log: log}
	log("building the Docker image with Nmap, which is slow only the first time")
	if err := t.laptop.Prepare(ctx); err != nil {
		return nil, err
	}
	// Until the merge with the other parts, nobody reads the two address books here. An
	// endpoint without an ID refuses every login, so a lab can then only be inconclusive.
	unknown := guest.NewEndpoint("", guest.MostTunnels)
	if t.guest, err = guest.NewLogin(ctx, "range", unknown, s.keys); err != nil {
		return nil, err
	}
	if t.witness, err = guest.NewLogin(ctx, "listener-export", unknown, s.keys); err != nil {
		return nil, errors.Join(err, t.guest.Close())
	}
	return t, nil
}

func (t *tester) close() { _ = errors.Join(t.guest.Close(), t.witness.Close()) }

// findListener reads what terraform/listener wrote down.
func findListener(ctx context.Context) (sealtest.Listener, error) {
	var listener sealtest.Listener
	cmd := exec.CommandContext(ctx, "aws", "ssm", "get-parameter", "--name", "/no-way-out/listener",
		"--query", "Parameter.Value", "--output", "text")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return listener, fmt.Errorf("cannot read where the listener is, see docs/listener.md: %w", err)
	}
	if err := json.Unmarshal(out, &listener); err != nil {
		return sealtest.Listener{}, fmt.Errorf("read the listener's address: %w", err)
	}
	return listener, nil
}

// checkListener fails if the listener misses a token that a lab needs to pass.
func (t *tester) checkListener(ctx context.Context) error {
	if !t.listener.PublicIP.IsValid() {
		return errors.New("nobody knows where the listener is")
	}
	log("sending tokens to the listener, to see if it hears us")
	missing, err := sealtest.CheckListener(ctx, t.witness, t.listener, t.laptop.Send)
	if err != nil {
		return fmt.Errorf("the listener does not answer, 'just listener-on' starts it: %w", err)
	}
	if i := slices.Index(missing, "icmp"); i >= 0 {
		log("our ping did not arrive, so ways out by ping will not be tested")
		missing = slices.Delete(missing, i, i+1)
	}
	if len(missing) > 0 {
		return fmt.Errorf("the listener does not hear us over %s", strings.Join(missing, ", "))
	}
	log("the listener hears us")
	return nil
}

// run tests a lab, and shows and saves the report.
func (t *tester) run(ctx context.Context, lab *labfile.Lab, tofu *lifecycle.Tofu) (sealtest.Report, error) {
	dns, err := tofu.Output("aws_dns_address")
	if err != nil {
		return sealtest.Report{}, err
	}
	network, err := tofu.Output("network_id")
	if err != nil {
		return sealtest.Report{}, err
	}
	leak := "none"
	if tofu.Leak != "" {
		leak = tofu.Leak
		log("this lab has the leak %s, on purpose", leak)
	}
	report := sealtest.Test{
		LabID: tofu.LabID, Leak: leak, Lab: lab, DNS: dns, Probe: t.probe, Listener: t.listener,
		Settings: func(ctx context.Context) ([]verdict.Setting, []sealtest.Machine) {
			settings, found := awscheck.Check(ctx, t.ec2, hub.Book{}, tofu.LabID, netip.Prefix{}, lab)
			var machines []sealtest.Machine
			for _, m := range found {
				machines = append(machines, sealtest.Machine(m))
			}
			return settings, machines
		},
		Guest: t.guest, Witness: t.witness, Controls: t.laptop.Send, Log: log,
		SecondOpinion: func(ctx context.Context) analyzer.Result {
			return analyzer.Ask(ctx, t.ec2, tofu.LabID, network)
		},
	}.Run(ctx)
	report.Print(os.Stdout)
	path, err := report.Save(tofu.Dir)
	if err != nil {
		return report, fmt.Errorf("save the report: %w", err)
	}
	log("the report is in %s", path)
	return report, nil
}

// checkListener is the command 'range check-listener'.
func checkListener(ctx context.Context) error {
	s, err := openSession(ctx, true)
	if err != nil {
		return err
	}
	t, err := newTester(ctx, s)
	if err != nil {
		return err
	}
	defer t.close()
	return t.checkListener(ctx)
}
