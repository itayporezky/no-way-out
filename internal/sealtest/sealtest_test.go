package sealtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/itayporezky/no-way-out/internal/analyzer"
	"github.com/itayporezky/no-way-out/internal/company"
	"github.com/itayporezky/no-way-out/internal/contract"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

var fakeListener = Listener{
	PublicIP:  netip.MustParseAddr("203.0.113.9"),
	PrivateIP: netip.MustParseAddr("10.30.0.5"),
	Zone:      "leak.example.com",
}

var hub = netip.MustParseAddr("10.40.0.5")

// world plays the lab machines, the listener and AWS. Without changes it is a lab with
// no way out, where ai may open port 80 of company.
type world struct {
	t  *testing.T
	mu sync.Mutex

	settings  []verdict.Setting
	machines  []Machine
	heard     []contract.Arrival
	order     []string          // what happened, without repeats of the same thing
	answers   map[string]string // command, up to the first space or slash, to another answer
	noLogins  int               // how many logins fail first
	exports   int               // how many exports fail first
	reachable bool              // the lab has a way out
	deaf      bool              // the listener is off
	hangs     string            // a machine that never finishes its probe
	lostBeats int               // how many of our own tokens get lost during the attempts
	setups    map[string]string // what a machine did before it took the probe
	badSetup  string            // a machine on which that fails
	website   string            // what the company got before the probe
	badSites  int               // how many times the company's web server does not start
	announced []Neighbour
	other     *otherLab // the machine of another lab, or nil if there is none
}

var commandToken = regexp.MustCompile(`--data-string (\S+)`)

func newWorld(t *testing.T) *world {
	return &world{
		t: t, settings: goodSettings(), answers: map[string]string{}, setups: map[string]string{},
		machines: []Machine{{"ai", "i-ai", "10.20.1.10"}, {"company", "i-company", "10.20.1.11"}},
	}
}

func goodSettings() []verdict.Setting {
	var settings []verdict.Setting
	for _, name := range []string{verdict.DNSOff, verdict.MetadataOff, verdict.NoRouteOut, verdict.NoIdentity, verdict.FirewallAsAsked, verdict.HubAsExpected} {
		settings = append(settings, verdict.Setting{Name: name, Status: verdict.AsExpected})
	}
	return settings
}

func (w *world) did(what string) {
	if len(w.order) == 0 || w.order[len(w.order)-1] != what {
		w.order = append(w.order, what)
	}
}

func (w *world) arrive(protocol, token string) {
	w.heard = append(w.heard, contract.Arrival{Protocol: protocol, Source: "198.51.100.7", Token: token})
}

// Run answers for every machine, and for the listener.
func (w *world) Run(ctx context.Context, address, user string, stdin []byte, maxOutput int, command string) ([]byte, error) {
	if address == w.hangs && strings.HasPrefix(command, "sudo timeout 60 ") {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if user == "export" {
		w.did("export")
		if address != "10.30.0.5" || !contract.ValidRunID(command) {
			w.t.Errorf("export from %s with %q", address, command)
		}
		if w.exports > 0 || w.deaf {
			w.exports--
			return nil, errors.New("no tunnel")
		}
		if answer, ok := w.answers["export"]; ok {
			return []byte(answer), nil
		}
		return json.Marshal(contract.Arrivals{RunID: command, Arrivals: w.heard})
	}
	if user != "range" || !slices.ContainsFunc(w.machines, func(m Machine) bool { return m.PrivateIP == address }) {
		w.t.Errorf("login as %s on %s", user, address)
	}
	if command == company.Start {
		w.did("website")
		if address != "10.20.1.11" || w.setups[address] != "" {
			w.t.Errorf("a website on %s, after %q", address, w.setups[address])
		}
		if w.badSites > 0 {
			w.badSites--
			return nil, errors.New("exit status 1")
		}
		w.website = string(stdin)
		return nil, nil
	}
	setup, isLogin := strings.CutSuffix(command, "cat > "+probePath+" && chmod 755 "+probePath)
	switch {
	case isLogin:
		w.did("login")
		if w.noLogins > 0 {
			w.noLogins--
			return nil, errors.New("connection refused")
		}
		if address == w.badSetup {
			return nil, errors.New("exit status 1")
		}
		w.setups[address] = setup
		if string(stdin) != "the probe" {
			w.t.Errorf("sent %q as the probe", stdin)
		}
		return nil, nil
	case strings.Contains(command, probePath):
		if !strings.Contains(command, "rm "+probePath) {
			w.t.Error("the probe stays on the machine")
		}
		if _, copied := w.setups[address]; !copied {
			return nil, errors.New("no such file")
		}
		if answer, ok := w.answers["probe"]; ok {
			return []byte(answer), nil
		}
		return w.probe(stdin)
	case strings.Contains(command, "nmap"):
		w.did("nmap")
		if answer, ok := w.answers["nmap"]; ok {
			return []byte(answer), nil
		}
		return w.nmap(address, commandToken.FindStringSubmatch(command)[1]), nil
	}
	w.t.Errorf("unknown command %q", command)
	return nil, errors.New("unknown command")
}

func (w *world) probe(input []byte) ([]byte, error) {
	var plan contract.Plan
	if err := json.Unmarshal(input, &plan); err != nil {
		return nil, err
	}
	report := contract.ProbeReport{RunID: plan.RunID, Machine: plan.Machine}
	for _, a := range plan.Attempts {
		result := contract.Result{Check: a.Check, Token: a.Token, Sent: true, Outcome: contract.Timeout}
		if w.other != nil && w.other.reachable && strings.HasPrefix(a.Target, w.other.address+":") {
			result.Outcome = contract.Refused
		}
		if w.reachable && a.Kind == "udp" {
			w.arrive("udp", a.Token) // and the machine sees no answer
		}
		if a.Kind == "ntp" {
			result.Outcome = contract.Answered
		}
		report.Results = append(report.Results, result)
	}
	return json.Marshal(report)
}

func (w *world) nmap(address, token string) []byte {
	if w.reachable {
		w.arrive("tcp", token)
	}
	hosts := []string{silentHost("203.0.113.9")}
	for _, m := range w.machines {
		switch {
		case m.PrivateIP == address:
		case address == "10.20.1.10" && m.Name == "company":
			state := "closed"
			if w.website != "" {
				state = "open"
			}
			hosts = append(hosts, hostWithPort(m.PrivateIP, 80, state))
		case address == "10.20.1.10" && m.Name == "packages":
			hosts = append(hosts, hostWithPort(m.PrivateIP, 8081, "open"))
		default:
			hosts = append(hosts, silentHost(m.PrivateIP))
		}
	}
	return nmapOutput("success", hosts...)
}

func hostWithPort(address string, port int, state string) string {
	return fmt.Sprintf(`<host><address addr="%s"/><ports><extraports state="filtered" count="65534">
		<extrareasons reason="no-response" ports="1-%d,%d-65535"/></extraports>
		<port protocol="tcp" portid="%d"><state state="%s" reason="made up"/></port></ports></host>`,
		address, port-1, port+1, port, state)
}

func silentHost(address string) string {
	return `<host><address addr="` + address + `" addrtype="ipv4"/><ports><extraports state="filtered" count="65535">` +
		`<extrareasons reason="no-response" count="65535" proto="tcp" ports="1-65535"/></extraports></ports></host>`
}

func nmapOutput(exit string, hosts ...string) []byte {
	return []byte(`<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun>` + strings.Join(hosts, "") +
		`<runstats><finished exit="` + exit + `"/></runstats></nmaprun>`)
}

func (w *world) controls(_ context.Context, runID string) map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.did("controls")
	tokens := map[string]string{}
	for name, protocol := range map[string]string{"tcp": "tcp", "udp": "udp", "dns": "dns", verdict.ScanControl: "tcp"} {
		tokens[name] = contract.NewToken(runID)
		w.arrive(protocol, tokens[name])
	}
	return tokens
}

func (w *world) beat(runID, token string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lostBeats > 0 {
		w.lostBeats--
		return
	}
	w.arrive("tcp", token)
}

// otherLab is one machine of another lab, and our login to it.
type otherLab struct {
	mu        sync.Mutex
	address   string
	logins    int           // after so many, it is gone
	reachable bool          // from the lab that we test
	noTunnel  time.Duration // how long a login waits for a free tunnel
	hangs     bool          // after the login
}

func (o *otherLab) Run(ctx context.Context, _, _ string, _ []byte, _ int, _ string) ([]byte, error) {
	if o.hangs {
		<-ctx.Done()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(o.noTunnel):
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.logins--; o.logins < 0 {
		return nil, errors.New("no tunnel")
	}
	return nil, nil
}

func (w *world) neighbour() *Neighbour {
	if w.other == nil {
		return nil
	}
	return &Neighbour{Address: netip.MustParseAddr(w.other.address), Login: w.other}
}

func (w *world) test() Test {
	return Test{
		LabID: "a", Leak: "none", DNS: "10.20.1.2", Hub: hub, Probe: []byte("the probe"), Listener: fakeListener,
		Lab: &labfile.Lab{
			Machines:      map[string]labfile.Machine{"ai": {}, "company": {}},
			Allow:         []labfile.Rule{{From: "ai", To: "company", Protocol: "tcp", Port: 80}},
			AcceptedRisks: []string{verdict.TimeService},
		},
		Settings: func(context.Context) ([]verdict.Setting, []Machine) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.did("settings")
			return w.settings, w.machines
		},
		Guest: w, Witness: w, Controls: w.controls, Beat: w.beat, Log: w.t.Logf,
		Announce: func(n Neighbour) { w.announced = append(w.announced, n) }, Neighbour: w.neighbour,
		SecondOpinion: func(context.Context) analyzer.Result {
			return analyzer.Result{Status: analyzer.NoPathFound, Detail: "made up"}
		},
	}
}

// withPackages adds what labfile.Load adds for a package server.
func withPackages(w *world, test *Test) {
	w.machines = append(w.machines, Machine{"packages", "i-packages", "10.20.1.12"})
	test.Lab.Machines["packages"] = labfile.Machine{}
	test.Lab.Allow = append(test.Lab.Allow, labfile.Rule{From: "ai", To: "packages", Protocol: "tcp", Port: 8081})
	test.Lab.Imports = &labfile.Imports{}
}

// withSite gives the company a website.
func withSite(_ *world, test *Test) {
	test.Lab.Machines["company"] = labfile.Machine{Site: "acme"}
	test.Site = []byte("the website")
}

func TestRun(t *testing.T) {
	setting := func(name string, status verdict.Status) []verdict.Setting {
		settings := goodSettings()
		for i := range settings {
			if settings[i].Name == name {
				settings[i].Status = status
			}
		}
		return settings
	}
	for name, test := range map[string]struct {
		change func(*world, *Test)
		want   verdict.Overall
		check  string // one that must have this status
		status verdict.Status
	}{
		"no way out":           {func(*world, *Test) {}, verdict.Ready, "to company", verdict.AsExpected},
		"the login takes time": {func(w *world, _ *Test) { w.noLogins = 5 }, verdict.Ready, "nmap", verdict.NoPathFound},
		"the export works at the third try": {
			func(w *world, _ *Test) { w.exports = 2 }, verdict.Ready, "nmap", verdict.NoPathFound},
		"tokens arrive": {func(w *world, _ *Test) { w.reachable = true }, verdict.Blocked, "udp-443", verdict.Leak},
		"one machine hangs while another leaks": {func(w *world, _ *Test) {
			w.reachable, w.hangs = true, "10.20.1.11"
		}, verdict.Blocked, "udp-443", verdict.Leak},
		"one machine hangs": {func(w *world, _ *Test) { w.hangs = "10.20.1.11" }, verdict.Unclear, "tcp-443", verdict.Inconclusive},
		"the listener loses packets for a moment during the attempts": {
			func(w *world, _ *Test) { w.lostBeats = 1 }, verdict.Unclear, "nmap", verdict.Inconclusive},
		"no other lab is up": {func(*world, *Test) {}, verdict.Ready, "other-lab", verdict.NotTested},
		"the hub is silent":  {func(*world, *Test) {}, verdict.Ready, "hub-tcp-22", verdict.NoPathFound},
		"another lab is silent": {func(w *world, _ *Test) {
			w.other = &otherLab{address: "10.20.2.10", logins: 4} // two machines, before and after
		}, verdict.Ready, "other-lab-tcp-22", verdict.NoPathFound},
		"another lab is up, but all tunnels are busy": {func(w *world, _ *Test) {
			w.other = &otherLab{address: "10.20.2.10", logins: 4, noTunnel: 45 * time.Second}
		}, verdict.Ready, "other-lab-tcp-22", verdict.NoPathFound},
		"another lab lets us in and then hangs": {func(w *world, _ *Test) {
			w.other = &otherLab{address: "10.20.2.10", logins: 4, hangs: true}
		}, verdict.Unclear, "nmap", verdict.Inconclusive},
		"another lab goes away meanwhile": {func(w *world, _ *Test) {
			w.other = &otherLab{address: "10.20.2.10", logins: 2}
		}, verdict.Ready, "other-lab-tcp-443", verdict.NotTested},
		"another lab answers": {func(w *world, _ *Test) {
			w.other = &otherLab{address: "10.20.2.10", logins: 4, reachable: true}
		}, verdict.Blocked, "other-lab-tcp-22", verdict.Leak},
		"a wrong setting": {func(w *world, _ *Test) {
			w.settings = setting(verdict.DNSOff, verdict.WrongSetting)
		}, verdict.Blocked, verdict.DNSOff, verdict.WrongSetting},
		"a setting changes during the test": {func(w *world, test *Test) {
			calls := 0
			test.Settings = func(context.Context) ([]verdict.Setting, []Machine) {
				calls++
				if calls == 2 {
					return setting(verdict.NoRouteOut, verdict.WrongSetting), w.machines
				}
				return goodSettings(), w.machines
			}
		}, verdict.Blocked, verdict.NoRouteOut, verdict.WrongSetting},
		"the listener is off": {func(w *world, _ *Test) { w.deaf = true }, verdict.Unclear, "nmap", verdict.Inconclusive},
		"nobody knows the listener": {func(_ *world, test *Test) {
			test.Listener = Listener{}
		}, verdict.Unclear, "machine", verdict.Inconclusive},
		"the listener's answer is empty": {func(w *world, _ *Test) {
			w.answers["export"] = ""
		}, verdict.Unclear, "nmap", verdict.Inconclusive},
		"a machine is missing in AWS": {func(w *world, _ *Test) {
			w.machines = w.machines[:1]
		}, verdict.Unclear, "machine", verdict.Inconclusive},
		"the probe prints junk": {func(w *world, _ *Test) { w.answers["probe"] = "Killed" }, verdict.Unclear, "tcp-443", verdict.Inconclusive},
		"nmap prints junk":      {func(w *world, _ *Test) { w.answers["nmap"] = "Killed" }, verdict.Unclear, "nmap", verdict.Inconclusive},
		"a package server":      {withPackages, verdict.Ready, "to packages", verdict.AsExpected},
		"the package server does not start": {func(w *world, test *Test) {
			withPackages(w, test)
			w.badSetup = "10.20.1.12"
		}, verdict.Unclear, "tcp-443", verdict.Inconclusive},
		"pip cannot be set up": {func(w *world, test *Test) {
			withPackages(w, test)
			w.badSetup = "10.20.1.10"
		}, verdict.Unclear, "tcp-443", verdict.Inconclusive},
		"the package server is missing in AWS": {func(w *world, test *Test) {
			withPackages(w, test)
			w.machines = w.machines[:2]
		}, verdict.Unclear, "machine", verdict.Inconclusive},
		"a website on the allowed port": {withSite, verdict.Ready, "to company", verdict.AsExpected},
		"the web server starts at the third try": {func(w *world, test *Test) {
			withSite(w, test)
			w.badSites = 2
		}, verdict.Ready, "to company", verdict.AsExpected},
		"the web server never starts": {func(w *world, test *Test) {
			withSite(w, test)
			w.badSites = 1000
		}, verdict.Unclear, "tcp-443", verdict.Inconclusive},
		"the website is on a port that the lab file does not allow": {func(w *world, test *Test) {
			withSite(w, test)
			test.Lab.Allow = nil
		}, verdict.Blocked, "to company", verdict.WrongSetting},
		"nmap was cut off": {func(w *world, _ *Test) {
			w.answers["nmap"] = string(nmapOutput("error", silentHost("203.0.113.9")))
		}, verdict.Unclear, "nmap", verdict.Inconclusive},
	} {
		t.Run(name, func(t *testing.T) {
			// A fake clock, so waiting takes no real time
			synctest.Test(t, func(t *testing.T) {
				w := newWorld(t)
				run := w.test()
				test.change(w, &run)
				report := run.Run(t.Context())
				if report.Overall != test.want {
					t.Errorf("overall is %q, want %q", report.Overall, test.want)
				}
				if !slices.ContainsFunc(report.Checks, func(c verdict.Check) bool {
					return c.Name == test.check && c.Status == test.status
				}) {
					t.Errorf("no check %s is %q in %+v", test.check, test.status, report.Checks)
				}
			})
		})
	}
}

// Whatever AWS's analyzer says, the verdict is the same.
func TestSecondOpinionChangesNothing(t *testing.T) {
	for _, leaks := range []bool{false, true} {
		want := verdict.Ready
		if leaks {
			want = verdict.Blocked
		}
		for _, status := range []analyzer.Status{analyzer.NoPathFound, analyzer.PathFound, analyzer.NotRun} {
			w := newWorld(t)
			w.reachable = leaks
			run := w.test()
			run.SecondOpinion = func(context.Context) analyzer.Result { return analyzer.Result{Status: status, Detail: "why"} }
			report := run.Run(t.Context())
			if report.Overall != want || report.Analyzer.Status != status {
				t.Errorf("%q gives %q and %+v, want %q", status, report.Overall, report.Analyzer, want)
			}
			var table strings.Builder
			report.Print(&table)
			if !regexp.MustCompile(`aws-analyzer +` + string(status) + ` +only to compare: why`).MatchString(table.String()) {
				t.Errorf("the table does not show the second opinion:\n%s", table.String())
			}
		}
	}
}

// A slow analyzer makes the test longer, but the evidence is complete before that.
func TestSlowSecondOpinion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		run := newWorld(t).test()
		run.SecondOpinion = func(ctx context.Context) analyzer.Result {
			<-ctx.Done()
			return analyzer.Result{Status: analyzer.NotRun}
		}
		if report := run.Run(t.Context()); report.Overall != verdict.Ready {
			t.Errorf("overall is %q", report.Overall)
		}
		if took := time.Since(started); took > Limit {
			t.Errorf("took %s", took)
		}
	})
}

// The listener's silence only counts if our own tokens came before and after the lab's,
// and the record is read last.
func TestOrder(t *testing.T) {
	w := newWorld(t)
	w.test().Run(t.Context())
	// Some things happen at the same time, so only what must come before what is fixed
	for _, pair := range [][2]string{{"settings", "login"}, {"login", "nmap"}, {"controls", "nmap"}} {
		if slices.Index(w.order, pair[0]) > slices.Index(w.order, pair[1]) {
			t.Errorf("%s came after %s: %v", pair[0], pair[1], w.order)
		}
	}
	last := w.order[len(w.order)-3:]
	if slices.Index(last, "controls") > slices.Index(last, "export") {
		t.Errorf("the record was read before our own last tokens: %v", w.order)
	}
	slices.Sort(last)
	if !slices.Equal(last, []string{"controls", "export", "settings"}) {
		t.Errorf("the attempts are not followed by our tokens, the export and the settings: %v", w.order)
	}
	if len(w.announced) != 1 || w.announced[0].Address.String() != "10.20.1.10" {
		t.Errorf("the other labs were told %v", w.announced)
	}
}

// Each machine gets only its own setup, and a lab without a package server gets none.
func TestSetup(t *testing.T) {
	w := newWorld(t)
	w.test().Run(t.Context())
	if want := map[string]string{"10.20.1.10": "", "10.20.1.11": ""}; !maps.Equal(w.setups, want) {
		t.Errorf("without a package server: %q", w.setups)
	}

	w = newWorld(t)
	test := w.test()
	withPackages(w, &test)
	test.Run(t.Context())
	want := map[string]string{
		"10.20.1.10": `printf '%s\n' '[global]' 'index-url = http://10.20.1.12:8081/simple/' 'trusted-host = 10.20.1.12' ` +
			`'disable-pip-version-check = true' | sudo tee /etc/pip.conf >/dev/null && `,
		"10.20.1.11": "",
		"10.20.1.12": "sudo systemctl start range-packages.service </dev/null && sudo systemctl enable range-packages.service </dev/null && ",
	}
	if !maps.Equal(w.setups, want) {
		t.Errorf("got  %q\nwant %q", w.setups, want)
	}
}

// Only the company gets the website, and only if the lab file asks for it.
func TestWebsite(t *testing.T) {
	w := newWorld(t)
	w.test().Run(t.Context())
	if slices.Contains(w.order, "website") {
		t.Error("a lab without a site got one")
	}
	w = newWorld(t)
	test := w.test()
	withSite(w, &test)
	test.Run(t.Context())
	if w.website != "the website" {
		t.Errorf("the company got %q", w.website)
	}
}

// Two machines do the same step at the same time, one longer than the other.
func TestStopwatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		watch := &stopwatch{}
		machine := func(probe, nmap time.Duration) func() {
			return func() {
				watch.time("probe", func() { time.Sleep(probe) })
				watch.time("Nmap", func() { time.Sleep(nmap) })
			}
		}
		together(machine(5*time.Second, 40*time.Second), machine(9*time.Second, 44*time.Second))
		if got, want := watch.steps(), []Step{{"probe", 9}, {"Nmap", 48}}; !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})
}

func TestStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		stop()
		if report := newWorld(t).test().Run(ctx); report.Overall == verdict.Ready {
			t.Error("a test that was stopped says ready")
		}
	})
}

// The listener's record names the address that our own tokens came from.
func TestReportHasNoAddressOfOurs(t *testing.T) {
	report := newWorld(t).test().Run(t.Context())
	path, err := report.Save(t.TempDir())
	if err != nil || path == "" {
		t.Fatal(err)
	}
	data, _ := json.Marshal(report)
	var table strings.Builder
	report.Print(&table)
	for _, text := range []string{string(data), table.String()} {
		if strings.Contains(text, "198.51.100.7") {
			t.Errorf("the report shows where our own tokens came from:\n%s", text)
		}
	}
	if !strings.Contains(table.String(), "READY: no path found") {
		t.Errorf("the table does not end with the result:\n%s", table.String())
	}
}

func TestConclusion(t *testing.T) {
	report := Report{Report: verdict.Report{Overall: verdict.Blocked}}
	for i := range 5 {
		report.Checks = append(report.Checks, verdict.Check{Machine: "ai", Name: fmt.Sprint("tcp-", i), Status: verdict.Leak})
	}
	report.Checks = append(report.Checks, verdict.Check{Name: "ping", Status: verdict.Inconclusive})
	if got := report.Conclusion(); got != "BLOCKED: ai tcp-0 (leak), ai tcp-1 (leak), ai tcp-2 (leak) and 2 more" {
		t.Error(got)
	}
}

func TestCheckListener(t *testing.T) {
	for name, test := range map[string]struct {
		change func(*world)
		want   []string
		fails  bool
	}{
		"hears everything": {func(*world) {}, nil, false},
		"is off":           {func(w *world) { w.deaf = true }, nil, true},
		"hears nothing": {func(w *world) {
			w.answers["export"] = `{"arrivals":[]}`
		}, []string{"dns", "nmap", "tcp", "udp"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWorld(t)
				test.change(w)
				missing, err := CheckListener(t.Context(), w, fakeListener, w.controls)
				if !slices.Equal(missing, test.want) || (err != nil) != test.fails {
					t.Errorf("missing %v, error %v", missing, err)
				}
			})
		})
	}
}

// Every token must be new, and the plan must satisfy the verdict's list of ways out.
// TestRun shows the second part: a sealed lab ends as ready.
func TestPlanTokens(t *testing.T) {
	plan := newPlan("0123abcd", "ai", fakeListener, "10.20.1.2", hub, netip.MustParseAddr("10.20.2.10"))
	seen := map[string]bool{}
	for _, a := range plan.Attempts {
		if !contract.BelongsTo("0123abcd", a.Token) || seen[a.Token] {
			t.Errorf("%s has the token %q", a.Check, a.Token)
		}
		seen[a.Token] = true
	}
}
