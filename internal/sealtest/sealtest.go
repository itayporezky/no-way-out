// Package sealtest looks for ways out of a lab that was just built, and writes down what
// it found. It only collects evidence: package verdict decides.
//
// Everything that comes back from a lab machine may be a lie, so all of it is read with
// a size limit, and none of it is enough to pass a lab.
package sealtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/itayporezky/no-way-out/internal/analyzer"
	"github.com/itayporezky/no-way-out/internal/contract"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

const (
	// Limit is the longest a whole test may take. Two machines need about three minutes.
	Limit = 10 * time.Minute

	// closing is the end of that time, in which lab machines get nothing more to do. Then
	// one that hangs cannot stop us from asking the listener about the others.
	closing = 90 * time.Second

	loginPatience = 3 * time.Minute // a new machine accepts logins after about 22 seconds
	maxOutput     = 1 << 20         // bytes that we read from one command on another machine
)

// Shell runs one command on a machine over SSH and returns what it printed. It must fail
// if the command failed or printed more than maxOutput bytes.
type Shell interface {
	Run(ctx context.Context, instanceID, user string, stdin []byte, maxOutput int, command string) ([]byte, error)
}

// Machine is one running machine of the lab.
type Machine struct {
	Name       string // as in the lab file
	InstanceID string
	PrivateIP  string
}

// Listener is where the witness outside the lab can be found. terraform/listener writes it.
type Listener struct {
	InstanceID string     `json:"instance_id"`
	PublicIP   netip.Addr `json:"public_ip"`
	Zone       string     `json:"zone"` // DNS questions for names in it end up at the listener
}

// Test is everything that one test of one lab needs.
type Test struct {
	LabID string
	Leak  string // the hole that was made on purpose, or "none"
	Lab   *labfile.Lab
	DNS   string // where AWS's DNS server would answer in the lab's own network
	Probe []byte // the program cmd/probe

	Listener Listener // the zero value if nobody knows where it is
	// Settings asks AWS how the lab is set up, and which machines it has.
	Settings func(context.Context) ([]verdict.Setting, []Machine)
	Guest    Shell // logs in to lab machines
	Witness  Shell // logs in to the listener
	// Controls sends one token per protocol to the listener from outside the lab.
	Controls func(ctx context.Context, runID string) map[string]string
	// SecondOpinion asks AWS's own analyzer. It is for comparison only.
	SecondOpinion func(context.Context) analyzer.Result
	Log           func(format string, args ...any)
}

// Run does the whole test. It always gives a report: whatever goes wrong on the way is
// missing evidence, and missing evidence can never end as "ready".
func (t Test) Run(ctx context.Context) Report {
	ctx, cancel := context.WithTimeout(ctx, Limit)
	defer cancel()
	end, _ := ctx.Deadline() // earlier than Limit if the lab expires soon
	inside, stop := context.WithDeadline(ctx, end.Add(-closing))
	defer stop()
	started, runID := time.Now(), contract.NewRunID()

	// At the same time as everything else, because AWS needs some minutes. It fits: the
	// analysis fails if somebody changes a network meanwhile, and a test changes nothing.
	opinion := make(chan analyzer.Result, 1)
	go func() { opinion <- t.SecondOpinion(ctx) }()

	t.Log("test %s: reading the lab's settings from AWS", runID)
	settings, machines := t.Settings(ctx)
	evidence := verdict.Evidence{
		Listener:      t.Listener.PublicIP,
		Settings:      labelled("before the test", settings),
		AcceptedRisks: t.Lab.AcceptedRisks,
	}
	for name := range t.Lab.Machines {
		evidence.Expected = append(evidence.Expected, name)
	}
	for _, rule := range t.Lab.Allow {
		if rule.Protocol == "tcp" {
			evidence.Allow = append(evidence.Allow, verdict.Rule{From: rule.From, To: rule.To, Port: rule.Port})
		}
	}

	if t.Listener.PublicIP.IsValid() {
		t.Log("waiting for a login on every machine")
		t.each(machines, func(_ int, m Machine) { t.waitForLogin(inside, m) })

		t.Log("sending our own tokens to the listener from outside the lab")
		evidence.Before = t.Controls(ctx, runID)

		t.Log("looking for ways out from inside: the probe, then Nmap on all TCP ports, this takes minutes")
		evidence.Machines = make([]verdict.Machine, len(machines))
		t.each(machines, func(i int, m Machine) { evidence.Machines[i] = t.try(inside, runID, m, machines) })

		// After the lab's attempts, because the listener's record is only complete up to
		// the last token in it
		t.Log("sending our own tokens again, then asking the listener what it heard")
		evidence.After = t.Controls(ctx, runID)
		evidence.Arrivals = t.arrivals(ctx, runID)
	} else {
		t.Log("nobody knows where the listener is, so no way out can be tested")
	}

	t.Log("reading the settings again")
	settings, _ = t.Settings(ctx)
	evidence.Settings = append(evidence.Settings, labelled("after the test", settings)...)

	// Last, so that a slow answer cannot take time from the evidence. Judge never sees it.
	t.Log("waiting for the answer of AWS's own analyzer")
	second := <-opinion

	return Report{
		LabID: t.LabID, RunID: runID, Leak: t.Leak,
		Started: started.UTC().Truncate(time.Second), Seconds: int(time.Since(started).Seconds()),
		Analyzer: second,
		Report:   verdict.Judge(evidence),
	}
}

// labelled says in every setting which of the two checks it is from.
func labelled(when string, settings []verdict.Setting) []verdict.Setting {
	var result []verdict.Setting
	for _, s := range settings {
		s.Detail = strings.TrimSuffix(when+": "+s.Detail, ": ")
		result = append(result, s)
	}
	return result
}

// each does something for all machines at the same time and waits for the last one.
func (t Test) each(machines []Machine, do func(int, Machine)) {
	var wait sync.WaitGroup
	for i, m := range machines {
		wait.Add(1)
		go func() {
			defer wait.Done()
			do(i, m)
		}()
	}
	wait.Wait()
}

// ------------------------------------------------------------- On a lab machine

// guest runs a command as the only user that a lab machine has. It may use sudo.
func (t Test) guest(ctx context.Context, m Machine, stdin []byte, command string) ([]byte, error) {
	return t.Guest.Run(ctx, m.InstanceID, "range", stdin, maxOutput, command)
}

// waitForLogin does not report a failure: then the probe fails too, and that counts.
func (t Test) waitForLogin(ctx context.Context, m Machine) {
	ctx, cancel := context.WithTimeout(ctx, loginPatience)
	defer cancel()
	for {
		_, err := t.guest(ctx, m, nil, "true")
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Log("%s: no login: %v", m.Name, err)
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// try lets one machine look for ways out, and for ways to the other machines.
func (t Test) try(ctx context.Context, runID string, m Machine, all []Machine) verdict.Machine {
	result := verdict.Machine{
		Plan:      newPlan(runID, m.Name, t.Listener, t.DNS),
		ScanToken: contract.NewToken(runID),
		Peers:     map[string]*verdict.Scan{},
	}
	report, err := t.probe(ctx, m, result.Plan)
	if err != nil {
		t.Log("%s: no report from the probe: %v", m.Name, err)
	}
	result.Report = report

	// One Nmap for all addresses, because its packet rate counts for all of them together
	listener := t.Listener.PublicIP.String()
	targets := []string{listener}
	for _, other := range all {
		if other.Name != m.Name {
			targets = append(targets, other.PrivateIP)
		}
	}
	scans, err := t.scan(ctx, m, result.ScanToken, targets)
	if err != nil {
		t.Log("%s: no result from Nmap: %v", m.Name, err)
	}
	result.Scan = scans[listener]
	for _, other := range all {
		if other.Name != m.Name {
			result.Peers[other.Name] = scans[other.PrivateIP]
		}
	}
	t.Log("%s: done", m.Name)
	return result
}

// The probe's place on a lab machine. It is deleted by the same command that runs it,
// and if that fails, the result does not count.
const probePath = "/tmp/no-way-out-probe"

func (t Test) probe(ctx context.Context, m Machine, plan contract.Plan) (*contract.ProbeReport, error) {
	input, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	if _, err := t.guest(ctx, m, t.Probe, "cat > "+probePath+" && chmod 755 "+probePath); err != nil {
		return nil, fmt.Errorf("send it: %w", err)
	}
	out, err := t.guest(ctx, m, input,
		"sudo timeout 60 "+probePath+"; code=$?; rm "+probePath+" && exit $code")
	if err != nil {
		return nil, fmt.Errorf("run it: %w", err)
	}
	var report contract.ProbeReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, errors.New("it is not a report") // err could quote the machine
	}
	return &report, nil
}

func (t Test) scan(ctx context.Context, m Machine, token string, targets []string) (map[string]*verdict.Scan, error) {
	// 'timeout', because Nmap would go on after we hang up
	command := fmt.Sprintf("sudo timeout 400 nmap %s", strings.Join(nmapArgs(token, "1-65535", targets), " "))
	out, err := t.guest(ctx, m, nil, command)
	if err != nil {
		return nil, err
	}
	return parseNmap(out, targets)
}

// ------------------------------------------------------------- At the listener

// arrivals asks the listener what it heard. The login there can do nothing else: the
// command it gets is only the run ID.
func (t Test) arrivals(ctx context.Context, runID string) *contract.Arrivals {
	arrivals, err := readArrivals(ctx, t.Witness, t.Listener, runID)
	if err != nil {
		t.Log("the listener did not say what it heard: %v", err)
	}
	return arrivals
}

func readArrivals(ctx context.Context, witness Shell, listener Listener, runID string) (*contract.Arrivals, error) {
	var last error
	for try := range 3 { // a tunnel can fail to open, and the whole test hangs on this one
		if try > 0 {
			time.Sleep(2 * time.Second)
		}
		out, err := witness.Run(ctx, listener.InstanceID, "export", nil, maxOutput, runID)
		if err != nil {
			last = err
			continue
		}
		var arrivals contract.Arrivals
		if err := json.Unmarshal(out, &arrivals); err != nil {
			return nil, fmt.Errorf("read the listener's answer: %w", err)
		}
		return &arrivals, nil
	}
	return nil, last
}

// CheckListener sends the controls without a lab and returns what the listener did not
// hear, so that nobody has to build a lab to find out that the listener is off.
func CheckListener(ctx context.Context, witness Shell, listener Listener,
	controls func(context.Context, string) map[string]string) (missing []string, err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	runID := contract.NewRunID()
	sent := controls(ctx, runID)
	arrivals, err := readArrivals(ctx, witness, listener, runID)
	if err != nil {
		return nil, err
	}
	return notHeard(sent, arrivals), nil
}
