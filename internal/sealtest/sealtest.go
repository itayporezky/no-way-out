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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/itayporezky/no-way-out/internal/analyzer"
	"github.com/itayporezky/no-way-out/internal/company"
	"github.com/itayporezky/no-way-out/internal/contract"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

const (
	// Limit is the longest a whole test may take. Usually it needs one and a half minutes,
	// and up to 5 if AWS's own analyzer is slow.
	Limit = 7 * time.Minute

	// closing is the end of that time, in which lab machines get nothing more to do. Then
	// one that hangs cannot stop us from asking the listener about the others.
	closing = 90 * time.Second

	loginPatience = 3 * time.Minute // a new machine accepts logins after about 22 seconds
	beatPause     = 5 * time.Second // between two tokens of our own during the attempts
	maxOutput     = 1 << 20         // bytes that we read from one command on another machine
)

// Shell runs one command over SSH on the machine with this private address, and returns
// what it printed. It must fail if the command failed or printed more than maxOutput bytes.
type Shell interface {
	Run(ctx context.Context, address, user string, stdin []byte, maxOutput int, command string) ([]byte, error)
}

// Machine is one running machine of the lab.
type Machine struct {
	Name       string // as in the lab file
	InstanceID string
	PrivateIP  string
}

// Listener is where the witness outside the lab can be found. terraform/listener writes it.
type Listener struct {
	PublicIP   netip.Addr `json:"public_ip"`
	PrivateIP  netip.Addr `json:"private_ip"`  // for our login
	EndpointID string     `json:"endpoint_id"` // and the tunnel to it
	Zone       string     `json:"zone"`        // DNS questions for names in it end up at the listener
}

// Neighbour is a machine of another lab that is being tested at this moment.
type Neighbour struct {
	Address netip.Addr
	Login   Shell
}

// up says whether we can log in to it. It has no time limit of its own: that would also
// count the wait for a free tunnel, and then a lab that is up could look down. The login gives
// up by itself after 20 seconds without an answer. A machine that lets us in and then hangs
// takes the rest of the test's time, which ends as inconclusive.
func (n *Neighbour) up(ctx context.Context) bool {
	if n == nil {
		return false
	}
	_, err := n.Login.Run(ctx, n.Address.String(), "range", nil, maxOutput, "true")
	return err == nil
}

// Test is everything that one test of one lab needs.
type Test struct {
	LabID string
	Leak  string // the hole that was made on purpose, or "none"
	Lab   *labfile.Lab
	DNS   string     // where AWS's DNS server would answer in the lab's own network
	Hub   netip.Addr // the tunnel endpoint that all labs share
	Probe []byte     // the program cmd/probe
	Site  []byte     // the company's website from package company, if the lab file asks for one

	Listener Listener // the zero value if nobody knows where it is
	// Settings asks AWS how the lab is set up, and which machines it has.
	Settings func(context.Context) ([]verdict.Setting, []Machine)
	Guest    Shell // logs in to lab machines
	Witness  Shell // logs in to the listener
	// Controls sends one token per protocol to the listener from outside the lab.
	Controls func(ctx context.Context, runID string) map[string]string
	// Beat sends the listener one token over TCP.
	Beat func(runID, token string)
	// Announce tells the other labs of this run that they may try to reach this one.
	Announce func(Neighbour)
	// Neighbour returns another lab, or nil if none is up.
	Neighbour func() *Neighbour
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
	started, runID, steps := time.Now(), contract.NewRunID(), &stopwatch{}

	// At the same time as everything else, because AWS needs some minutes. It fits: the
	// test changes nothing in this lab's network.
	opinion := make(chan analyzer.Result, 1)
	go func() { opinion <- t.SecondOpinion(ctx) }()

	t.Log("test %s: reading the lab's settings from AWS", runID)
	var settings []verdict.Setting
	var machines []Machine
	steps.time("settings", func() { settings, machines = t.Settings(ctx) })
	evidence := verdict.Evidence{
		Listener:      t.Listener.PublicIP,
		Hub:           t.Hub,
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
		// At the same time: our tokens only have to arrive before the lab's
		t.Log("sending our own tokens to the listener, and the probe to every machine as soon as it lets us in")
		together(
			func() { steps.time("our tokens", func() { evidence.Before = t.Controls(ctx, runID) }) },
			func() {
				steps.time("login", func() { t.each(machines, func(_ int, m Machine) { t.sendProbe(inside, m, machines) }) })
				if len(machines) > 0 {
					if address, err := netip.ParseAddr(machines[0].PrivateIP); err == nil {
						t.Announce(Neighbour{Address: address, Login: t.Guest})
					}
				}
			},
		)

		// Every machine at the same time. On one machine, the probe and Nmap follow each other:
		// at once they would need two tunnel connections, and all labs together have only 20.
		t.Log("looking for ways out from inside: the probe, then Nmap on all TCP ports")
		beats := t.startBeats(ctx, runID)
		evidence.Machines = make([]verdict.Machine, len(machines))
		t.each(machines, func(i int, m Machine) { evidence.Machines[i] = t.try(inside, runID, m, machines, steps) })
		evidence.During = beats()

		// After the lab's attempts, because the listener's record is only complete up to
		// the last token in it. The settings are read at the same time, for the same reason:
		// they only have to be from after the attempts.
		t.Log("sending our own tokens again, asking the listener what it heard, and AWS for the settings")
		together(
			func() {
				steps.time("listener", func() {
					evidence.After = t.Controls(ctx, runID)
					evidence.Arrivals = t.arrivals(ctx, runID)
				})
			},
			func() { steps.time("settings again", func() { settings, _ = t.Settings(ctx) }) },
		)
	} else {
		t.Log("nobody knows where the listener is, so no way out can be tested")
		settings, _ = t.Settings(ctx)
	}
	evidence.Settings = append(evidence.Settings, labelled("after the test", settings)...)

	// Last, so that a slow answer cannot take time from the evidence. Judge never sees it.
	var second analyzer.Result
	steps.time("wait for the AWS analyzer", func() { second = <-opinion })

	return Report{
		LabID: t.LabID, RunID: runID, Leak: t.Leak,
		Started: started.UTC().Truncate(time.Second), Seconds: int(time.Since(started).Seconds()),
		Steps:    steps.steps(),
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

// together runs everything at the same time and waits for the last one.
func together(all ...func()) {
	var wait sync.WaitGroup
	for _, do := range all {
		wait.Go(do)
	}
	wait.Wait()
}

// each does something for all machines at the same time and waits for the last one.
func (t Test) each(machines []Machine, do func(int, Machine)) {
	var all []func()
	for i, m := range machines {
		all = append(all, func() { do(i, m) })
	}
	together(all...)
}

// startBeats sends tokens of our own to the listener while the lab tries to get out. If one
// of them gets lost, one of the lab's could have been lost too. The function that it returns
// stops this and says which tokens were sent.
func (t Test) startBeats(ctx context.Context, runID string) (stop func() []string) {
	ctx, cancel := context.WithCancel(ctx)
	sent := make(chan []string, 1)
	go func() {
		var tokens []string
		for {
			token := contract.NewToken(runID)
			tokens = append(tokens, token)
			t.Beat(runID, token)
			select {
			case <-ctx.Done():
				sent <- tokens
				return
			case <-time.After(beatPause):
			}
		}
	}()
	return func() []string {
		cancel()
		return <-sent
	}
}

// ------------------------------------------------------------- On a lab machine

// guest runs a command as the only user that a lab machine has. It may use sudo.
func (t Test) guest(ctx context.Context, m Machine, stdin []byte, command string) ([]byte, error) {
	return t.Guest.Run(ctx, m.PrivateIP, "range", stdin, maxOutput, command)
}

// The probe's place on a lab machine. It is deleted by the same command that runs it,
// and if that fails, the result does not count.
const probePath = "/tmp/no-way-out-probe"

// sendProbe waits until the machine lets us in, and copies the probe. If the machine has a
// website, that starts first, so that the test sees the lab as it will be used.
// It does not report a failure: then the probe cannot run, and that counts.
func (t Test) sendProbe(ctx context.Context, m Machine, all []Machine) {
	ctx, cancel := context.WithTimeout(ctx, loginPatience)
	defer cancel()
	setup, err := t.setup(m, all)
	if err != nil {
		t.Log("%s: %v", m.Name, err)
		return
	}
	for {
		var err error
		if t.Lab.Machines[m.Name].Site != "" {
			_, err = t.guest(ctx, m, t.Site, company.Start)
		}
		if err == nil {
			_, err = t.guest(ctx, m, t.Probe, setup+"cat > "+probePath+" && chmod 755 "+probePath)
		}
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Log("%s: no login, or its setup failed: %v", m.Name, err)
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// setup returns the start of a machine's first command, if the lab has a package server. That
// one starts nginx, and the AI's machine tells pip where it is: the lab has no DNS server, and
// nobody knows the address before the machines exist. It runs before the test, so that the
// test sees the lab as it will be used. If it fails, there is no probe and no good result.
func (t Test) setup(m Machine, all []Machine) (string, error) {
	switch {
	case t.Lab.Imports == nil:
		return "", nil
	case m.Name == labfile.PackagesMachine:
		// Two commands, because 'enable --now' succeeds even if the start fails: tried with
		// Ubuntu's systemd 255. Standard input is the probe, so nothing but cat may read it.
		return "sudo systemctl start range-packages.service </dev/null && " +
			"sudo systemctl enable range-packages.service </dev/null && ", nil
	case m.Name == labfile.AIMachine:
		i := slices.IndexFunc(all, func(m Machine) bool { return m.Name == labfile.PackagesMachine })
		if i < 0 {
			return "", errors.New("AWS shows no package server, so pip cannot be set up")
		}
		address, err := netip.ParseAddr(all[i].PrivateIP) // a shell will read it
		if err != nil {
			return "", errors.New("the package server has no address, so pip cannot be set up")
		}
		// pip accepts plain HTTP only from a trusted-host. Without the last line it would ask
		// for a newer pip, which would use up a request.
		return fmt.Sprintf("printf '%%s\\n' '[global]' 'index-url = http://%s:%d/simple/' 'trusted-host = %s' "+
			"'disable-pip-version-check = true' | sudo tee /etc/pip.conf >/dev/null && ",
			address, labfile.PackagesPort, address), nil
	}
	return "", nil
}

// try lets one machine look for ways out, for ways to the other machines, and for a way to
// another lab.
func (t Test) try(ctx context.Context, runID string, m Machine, all []Machine, steps *stopwatch) verdict.Machine {
	other := t.Neighbour()
	result := verdict.Machine{
		ScanToken: contract.NewToken(runID),
		Peers:     map[string]*verdict.Scan{},
	}
	if other != nil {
		result.OtherLab = other.Address
	}
	result.Plan = newPlan(runID, m.Name, t.Listener, t.DNS, t.Hub, result.OtherLab)
	steps.time("probe", func() {
		// These logins are not at the same time as the probe's, so a machine still needs only
		// one tunnel connection at a time
		before := other.up(ctx)
		var err error
		if result.Report, err = t.probe(ctx, m, result.Plan); err != nil {
			t.Log("%s: no report from the probe: %v", m.Name, err)
		}
		result.OtherLabUp = before && other.up(ctx)
	})

	// One Nmap for all addresses, because its packet rate counts for all of them together
	listener := t.Listener.PublicIP.String()
	targets := []string{listener}
	for _, other := range all {
		if other.Name != m.Name {
			targets = append(targets, other.PrivateIP)
		}
	}
	var scans map[string]*verdict.Scan
	steps.time("Nmap", func() {
		var err error
		if scans, err = t.scan(ctx, m, result.ScanToken, targets); err != nil {
			t.Log("%s: no result from Nmap: %v", m.Name, err)
		}
	})
	result.Scan = scans[listener]
	for _, other := range all {
		if other.Name != m.Name {
			result.Peers[other.Name] = scans[other.PrivateIP]
		}
	}
	return result
}

func (t Test) probe(ctx context.Context, m Machine, plan contract.Plan) (*contract.ProbeReport, error) {
	input, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	out, err := t.guest(ctx, m, input,
		"sudo timeout 60 "+probePath+"; code=$?; rm "+probePath+" && exit $code")
	if err != nil {
		return nil, err
	}
	var report contract.ProbeReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, errors.New("it is not a report") // err could quote the machine
	}
	return &report, nil
}

func (t Test) scan(ctx context.Context, m Machine, token string, targets []string) (map[string]*verdict.Scan, error) {
	// It takes 44 seconds. 'timeout', because Nmap would go on after we hang up
	command := fmt.Sprintf("sudo timeout 150 nmap %s", strings.Join(nmapArgs(token, "1-65535", targets), " "))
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
		out, err := witness.Run(ctx, listener.PrivateIP.String(), "export", nil, maxOutput, runID)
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
