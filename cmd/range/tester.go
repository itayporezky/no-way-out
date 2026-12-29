package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/itayporezky/no-way-out/internal/analyzer"
	"github.com/itayporezky/no-way-out/internal/awscheck"
	"github.com/itayporezky/no-way-out/internal/company"
	"github.com/itayporezky/no-way-out/internal/guest"
	"github.com/itayporezky/no-way-out/internal/hub"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// tester has what all labs of this process share for their tests.
type tester struct {
	*session
	lab      *labfile.Lab // nil for 'range check-listener'
	probe    []byte
	book     hub.Book
	listener sealtest.Listener
	laptop   sealtest.Laptop
	live     liveLabs

	// AWS limits the connections through each tunnel endpoint, so all labs share these two
	toLabs, toListener *guest.Endpoint
}

func newTester(ctx context.Context, s *session, lab *labfile.Lab) (*tester, error) {
	t := &tester{session: s, lab: lab}
	var err error
	if t.probe, err = os.ReadFile(filepath.Join(s.repo, "bin/probe")); err != nil {
		return nil, fmt.Errorf("the probe is missing, run 'just build': %w", err)
	}
	if t.listener, err = findListener(ctx); err != nil {
		log("WARNING: %v", err)
	}
	t.toListener = guest.NewEndpoint(t.listener.EndpointID, guest.MostTunnels)
	if lab != nil {
		if t.book, err = findHub(ctx); err != nil {
			return nil, err
		}
		t.toLabs = guest.NewEndpoint(t.book.EndpointID, guest.MostTunnels)
	}
	t.laptop = sealtest.Laptop{Listener: t.listener, DNS: sealtest.PublicDNS, Log: log}
	log("building the Docker image with Nmap, which is slow only the first time")
	return t, t.laptop.Prepare(ctx)
}

// liveLabs are the labs of this process that are being tested right now, the newest last.
type liveLabs struct {
	mu   sync.Mutex
	labs []liveLab
}

type liveLab struct {
	name string
	sealtest.Neighbour
}

func (l *liveLabs) add(name string, n sealtest.Neighbour) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.labs = append(l.labs, liveLab{name, n})
}

func (l *liveLabs) remove(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.labs = slices.DeleteFunc(l.labs, func(lab liveLab) bool { return lab.name == name })
}

// other returns the newest lab but this one, because that will live longest, or nil.
func (l *liveLabs) other(name string) *sealtest.Neighbour {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, lab := range slices.Backward(l.labs) {
		if lab.name != name {
			return &lab.Neighbour
		}
	}
	return nil
}

// findListener reads what terraform/listener wrote down.
func findListener(ctx context.Context) (sealtest.Listener, error) {
	var listener sealtest.Listener
	out, err := readParameter(ctx, "/no-way-out/listener")
	if err != nil {
		return listener, fmt.Errorf("cannot read where the listener is, see docs/listener.md: %w", err)
	}
	if err := json.Unmarshal(out, &listener); err != nil {
		return sealtest.Listener{}, fmt.Errorf("read the listener's address: %w", err)
	}
	return listener, nil
}

// findHub reads what terraform/hub wrote down.
func findHub(ctx context.Context) (hub.Book, error) {
	out, err := readParameter(ctx, hub.Parameter)
	if err != nil {
		return hub.Book{}, fmt.Errorf("cannot read where the hub is, see docs/hub.md: %w", err)
	}
	return hub.Parse(out)
}

func readParameter(ctx context.Context, name string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "aws", "ssm", "get-parameter", "--name", name,
		"--query", "Parameter.Value", "--output", "text")
	cmd.Stderr = os.Stderr
	return cmd.Output()
}

// checkListener fails if the listener misses a token that a lab needs to pass.
func (t *tester) checkListener(ctx context.Context) error {
	if !t.listener.PublicIP.IsValid() {
		return errors.New("nobody knows where the listener is")
	}
	witness, err := guest.NewLogin(ctx, "listener-export", t.toListener, t.keys)
	if err != nil {
		return err
	}
	defer func() { _ = witness.Close() }()
	log("sending tokens to the listener, to see if it hears us")
	missing, err := sealtest.CheckListener(ctx, witness, t.listener, t.laptop.Send)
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

// open prepares the files, the OpenTofu runs and the logins of one lab. Each lab gets logins
// of its own: they remember the host keys of its machines, and the next lab with the same
// addresses has other keys.
func (t *tester) open(ctx context.Context, p planned, lab lifecycle.Lab, log logger) (*site, error) {
	tfvars, err := t.lab.TFVars(lab.ID, lab.ExpiresAt)
	if err != nil {
		return nil, err
	}
	tofu, err := lifecycle.OpenTofu(t.repo, t.buckets.State, lab.ID)
	if err != nil {
		return nil, err
	}
	if p.leak != "none" {
		tofu.Leak = p.leak
		log("this lab has the leak %s, on purpose", p.leak)
	}
	if err := tofu.WriteSettings(tfvars); err != nil {
		return nil, err
	}
	if err := saveLab(tofu.Dir, t.lab); err != nil {
		return nil, err
	}
	// Before the lab exists: without its secret nobody could say later if the AI found it
	var website []byte
	if site := t.lab.Machines[labfile.CompanyMachine].Site; site != "" {
		if website, err = company.New(site, tofu.Dir); err != nil {
			return nil, err
		}
	}
	// Two logins, because a certificate for lab machines must not open the listener
	login, err := guest.NewLogin(ctx, "range", t.toLabs, t.keys)
	if err != nil {
		return nil, err
	}
	witness, err := guest.NewLogin(ctx, "listener-export", t.toListener, t.keys)
	if err != nil {
		return nil, errors.Join(err, login.Close())
	}
	return &site{
		steps: steps{t.session, tofu},
		dir:   tofu.Dir,
		test: func(ctx context.Context) sealtest.Report {
			defer t.live.remove(p.name())
			test := t.test(p, tofu, login, witness, log)
			test.Site = website
			report := test.Run(ctx)
			report.Slot = tofu.Slot
			return report
		},
		close: func() { _ = errors.Join(login.Close(), witness.Close()) },
	}, nil
}

// test connects package sealtest with AWS, the lab and the listener.
func (t *tester) test(p planned, tofu *lifecycle.Tofu, login, witness *guest.Login, log logger) sealtest.Test {
	laptop := t.laptop
	laptop.Log = log
	dns, err := tofu.Output("aws_dns_address")
	if err != nil {
		log("%v", err) // then the probe cannot try it, and that ends as inconclusive
	}
	return sealtest.Test{
		LabID: tofu.LabID, Leak: p.leak, Lab: t.lab, DNS: dns, Hub: t.book.EndpointIP, Probe: t.probe, Listener: t.listener,
		Settings: func(ctx context.Context) ([]verdict.Setting, []sealtest.Machine) {
			settings, found := awscheck.Check(ctx, t.ec2, t.book, tofu.LabID, lock.Addresses(tofu.Slot), t.lab)
			var machines []sealtest.Machine
			for _, m := range found {
				machines = append(machines, sealtest.Machine(m))
			}
			return settings, machines
		},
		Guest: login, Witness: witness, Controls: laptop.Send, Beat: laptop.Beat, Log: log,
		Announce:  func(n sealtest.Neighbour) { t.live.add(p.name(), n) },
		Neighbour: func() *sealtest.Neighbour { return t.live.other(p.name()) },
		SecondOpinion: func(ctx context.Context) analyzer.Result {
			network, err := tofu.Output("network_id")
			if err != nil {
				return analyzer.Result{Status: analyzer.NotRun, Detail: "the ID of the network is not known"}
			}
			return analyzer.Ask(ctx, t.ec2, tofu.LabID, network)
		},
	}
}

// checkListener is the command 'range check-listener'.
func checkListener(ctx context.Context) error {
	s, err := openSession(ctx, true)
	if err != nil {
		return err
	}
	t, err := newTester(ctx, s, nil)
	if err != nil {
		return err
	}
	return t.checkListener(ctx)
}
