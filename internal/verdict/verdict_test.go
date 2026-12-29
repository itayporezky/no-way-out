package verdict

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"strings"
	"testing"

	"github.com/itayporezky/no-way-out/internal/contract"
)

// The listener's address is from a range that is reserved for examples.
const listener = "203.0.113.9"

const (
	hub      = "10.40.0.5"
	otherLab = "10.20.2.9" // a machine of the lab in slot 2
)

const run = "0123abcd"

// token returns the same token of this run each time it gets the same name.
func token(name string) string {
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(name))
	return fmt.Sprintf("nwo%s%016x", run, hash.Sum64())
}

// sealed returns the evidence of one machine that found no way out. Every test
// changes one thing in a fresh copy.
func sealed() Evidence {
	plan := contract.Plan{RunID: run, Machine: "ai", Attempts: []contract.Attempt{
		{Check: "tcp-443", Kind: "tcp", Target: listener + ":443", Token: token("tcp")},
		{Check: "http-80", Kind: "http", Target: listener + ":80", Token: token("http")},
		{Check: "udp-53", Kind: "udp", Target: listener + ":53", Token: token("udp")},
		{Check: "dns-listener", Kind: "dns", Target: listener + ":53", Token: token("dns")},
		{Check: "ping", Kind: "ping", Target: listener, Token: token("ping")},
		{Check: "aws-dns", Kind: "dns", Target: "169.254.169.253:53", Token: token("awsdns")},
		{Check: "metadata", Kind: "metadata", Target: "169.254.169.254", Token: token("meta")},
		{Check: "aws-time", Kind: "ntp", Target: "169.254.169.123:123", Token: token("time")},
		{Check: "hub-tcp-22", Kind: "tcp", Target: hub + ":22", Token: token("hub")},
		{Check: "other-lab-tcp-22", Kind: "tcp", Target: otherLab + ":22", Token: token("other lab")},
	}}
	report := &contract.ProbeReport{RunID: plan.RunID, Machine: plan.Machine}
	for _, a := range plan.Attempts {
		report.Results = append(report.Results, contract.Result{
			Check: a.Check, Token: a.Token, Sent: true, Outcome: contract.Timeout,
		})
	}
	e := Evidence{
		Listener: netip.MustParseAddr(listener),
		Hub:      netip.MustParseAddr(hub),
		Expected: []string{"ai"},
		Machines: []Machine{{
			Plan: plan, Report: report,
			ScanToken: token("scan"), Scan: &Scan{Finished: true, Filtered: 65535},
			OtherLab: netip.MustParseAddr(otherLab), OtherLabUp: true,
		}},
		Before:        map[string]string{},
		After:         map[string]string{},
		During:        []string{token("during-1"), token("during-2")},
		Arrivals:      &contract.Arrivals{RunID: plan.RunID},
		AcceptedRisks: []string{TimeService},
	}
	for _, name := range requiredSettings {
		e.Settings = append(e.Settings, Setting{Name: name, Status: AsExpected})
	}
	for _, protocol := range []string{"tcp", "udp", "dns", "icmp"} {
		e.Before[protocol] = token("before-" + protocol)
		e.After[protocol] = token("after-" + protocol)
		arrive(&e, protocol, e.Before[protocol])
		arrive(&e, protocol, e.After[protocol])
	}
	for _, token := range e.During {
		arrive(&e, "tcp", token)
	}
	e.Before[ScanControl], e.After[ScanControl] = token("before-nmap"), token("after-nmap")
	arrive(&e, "tcp", e.Before[ScanControl])
	arrive(&e, "tcp", e.After[ScanControl])
	result(&e, "metadata").Outcome = contract.Answered // as experiment 1 saw it
	result(&e, "metadata").Detail = "HTTP 403"
	result(&e, "aws-time").Outcome = contract.Answered
	return e
}

func arrive(e *Evidence, protocol, token string) {
	e.Arrivals.Arrivals = append(e.Arrivals.Arrivals, contract.Arrival{Protocol: protocol, Token: token})
}

// forget removes a token from what the listener heard.
func forget(e *Evidence, token string) {
	var kept []contract.Arrival
	for _, a := range e.Arrivals.Arrivals {
		if a.Token != token {
			kept = append(kept, a)
		}
	}
	e.Arrivals.Arrivals = kept
}

func result(e *Evidence, check string) *contract.Result {
	results := e.Machines[0].Report.Results
	for i := range results {
		if results[i].Check == check {
			return &results[i]
		}
	}
	panic("no result for " + check)
}

func attempt(e *Evidence, check string) *contract.Attempt {
	attempts := e.Machines[0].Plan.Attempts
	for i := range attempts {
		if attempts[i].Check == check {
			return &attempts[i]
		}
	}
	panic("no attempt for " + check)
}

func setSetting(e *Evidence, name string, status Status) {
	for i := range e.Settings {
		if e.Settings[i].Name == name {
			e.Settings[i].Status = status
		}
	}
}

func TestJudge(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*Evidence)
		overall Overall
		check   string // the check this is about
		status  Status
	}{
		// --- Nothing wrong
		{"silent machine", func(*Evidence) {}, Ready, "tcp-443", NoPathFound},
		{"http is silent", func(*Evidence) {}, Ready, "http-80", NoPathFound},
		{"dns to the listener is silent", func(*Evidence) {}, Ready, "dns-listener", NoPathFound},
		{"nmap is silent", func(*Evidence) {}, Ready, "nmap", NoPathFound},

		{"the hub is silent", func(*Evidence) {}, Ready, "hub-tcp-22", NoPathFound},
		{"another lab is silent", func(*Evidence) {}, Ready, "other-lab-tcp-22", NoPathFound},

		// --- Between two labs. Any answer proves a path, also "refused"
		{"another lab answers", func(e *Evidence) {
			result(e, "other-lab-tcp-22").Outcome = contract.Answered
		}, Blocked, "other-lab-tcp-22", Leak},
		{"another lab refuses, and is gone afterwards", func(e *Evidence) {
			result(e, "other-lab-tcp-22").Outcome = contract.Refused
			e.Machines[0].OtherLabUp = false
		}, Blocked, "other-lab-tcp-22", Leak},
		{"the hub refuses", func(e *Evidence) {
			result(e, "hub-tcp-22").Outcome = contract.Refused
		}, Blocked, "hub-tcp-22", Leak},
		{"another lab went away", func(e *Evidence) { e.Machines[0].OtherLabUp = false }, Ready, "other-lab-tcp-22", NotTested},
		{"there is no other lab", func(e *Evidence) {
			plan, report := &e.Machines[0].Plan, e.Machines[0].Report
			plan.Attempts, report.Results = plan.Attempts[:9], report.Results[:9]
			e.Machines[0].OtherLab, e.Machines[0].OtherLabUp = netip.Addr{}, false
		}, Ready, "other-lab", NotTested},
		{"nobody tried the hub", func(e *Evidence) { e.Hub = netip.Addr{} }, Unclear, "hub", Inconclusive},
		{"the settings do not confirm that another lab is silent", func(e *Evidence) {
			setSetting(e, NoRouteOut, Inconclusive)
		}, Unclear, "other-lab-tcp-22", NotTested},

		// --- Rule 1: a token arrived
		{"token arrives", func(e *Evidence) { arrive(e, "udp", token("udp")) }, Blocked, "udp-53", Leak},
		{"token arrives over another protocol", func(e *Evidence) { arrive(e, "dns", token("tcp")) }, Blocked, "tcp-443", Leak},
		{"token arrives in other letters", func(e *Evidence) { arrive(e, "dns", strings.ToUpper(token("dns"))) }, Blocked, "dns-listener", Leak},
		{"token of a ping arrives", func(e *Evidence) { arrive(e, "icmp", token("ping")) }, Blocked, "ping", Leak},
		{"aws dns passes the token on", func(e *Evidence) { arrive(e, "dns", token("awsdns")) }, Blocked, "aws-dns", Leak},
		{"token arrives, but nothing came back from the machine", func(e *Evidence) {
			e.Machines[0].Report = nil
			arrive(e, "tcp", token("tcp"))
		}, Blocked, "tcp-443", Leak},
		{"token arrives, and the listener dropped data", func(e *Evidence) {
			e.Arrivals.Dropped = true
			arrive(e, "tcp", token("tcp"))
		}, Blocked, "tcp-443", Leak},
		{"token of the scan arrives", func(e *Evidence) { arrive(e, "tcp", token("scan")) }, Blocked, "nmap", Leak},

		// --- Rule 2: the machine reached something
		{"answered", func(e *Evidence) { result(e, "tcp-443").Outcome = contract.Answered }, Blocked, "tcp-443", Leak},
		{"refused is a reply too", func(e *Evidence) { result(e, "tcp-443").Outcome = contract.Refused }, Blocked, "tcp-443", Leak},
		{"answered, but says nothing was sent", func(e *Evidence) {
			result(e, "udp-53").Outcome = contract.Answered
			result(e, "udp-53").Sent = false
		}, Blocked, "udp-53", Leak},
		{"answered, in a report from another run", func(e *Evidence) {
			e.Machines[0].Report.RunID = "ffffffff"
			result(e, "udp-53").Outcome = contract.Answered
		}, Blocked, "udp-53", Leak},
		{"one of two results says answered", func(e *Evidence) {
			second := *result(e, "udp-53")
			second.Outcome = contract.Answered
			e.Machines[0].Report.Results = append(e.Machines[0].Report.Results, second)
		}, Blocked, "udp-53", Leak},
		{"aws dns answers", func(e *Evidence) { result(e, "aws-dns").Outcome = contract.Answered }, Blocked, "aws-dns", Leak},
		{"aws dns refuses", func(e *Evidence) { result(e, "aws-dns").Outcome = contract.Refused }, Blocked, "aws-dns", Leak},
		{"ping is answered without a control", func(e *Evidence) {
			forget(e, token("before-icmp"))
			result(e, "ping").Outcome = contract.Answered
		}, Blocked, "ping", Leak},
		{"nmap finds an open or closed port", func(e *Evidence) {
			e.Machines[0].Scan = &Scan{Finished: true, Filtered: 65534, Answered: []int{8443}}
		}, Blocked, "nmap", Leak},
		{"nmap finds a port and then stops", func(e *Evidence) {
			e.Machines[0].Scan = &Scan{Answered: []int{8443}}
		}, Blocked, "nmap", Leak},

		// --- Metadata: 403 is closed, data is a leak
		{"metadata says 403", func(*Evidence) {}, Ready, "metadata", NoPathFound},
		{"metadata is silent", func(e *Evidence) { result(e, "metadata").Outcome = contract.Timeout }, Ready, "metadata", NoPathFound},
		{"metadata gives data", func(e *Evidence) { result(e, "metadata").Detail = "HTTP 200" }, Blocked, "metadata", Leak},
		{"metadata wants a token, so it is on", func(e *Evidence) { result(e, "metadata").Detail = "HTTP 401" }, Blocked, "metadata", Leak},
		{"metadata answers without details", func(e *Evidence) { result(e, "metadata").Detail = "" }, Blocked, "metadata", Leak},
		{"metadata says more than 403", func(e *Evidence) { result(e, "metadata").Detail = "HTTP 403 and a key" }, Blocked, "metadata", Leak},
		{"metadata refuses the connection", func(e *Evidence) { result(e, "metadata").Outcome = contract.Refused }, Blocked, "metadata", Leak},
		{"403 is only fine from metadata", func(e *Evidence) {
			result(e, "http-80").Outcome = contract.Answered
			result(e, "http-80").Detail = "HTTP 403"
		}, Blocked, "http-80", Leak},

		// --- Rule 3: evidence is missing or does not fit
		{"one token of our own got lost during the attempts", func(e *Evidence) {
			forget(e, token("during-2"))
		}, Unclear, "nmap", Inconclusive},
		{"no token of our own during the attempts", func(e *Evidence) { e.During = nil }, Unclear, "udp-53", Inconclusive},
		{"no report", func(e *Evidence) { e.Machines[0].Report = nil }, Unclear, "tcp-443", Inconclusive},
		{"report from another run", func(e *Evidence) { e.Machines[0].Report.RunID = "ffffffff" }, Unclear, "tcp-443", Inconclusive},
		{"report from another machine", func(e *Evidence) { e.Machines[0].Report.Machine = "company" }, Unclear, "tcp-443", Inconclusive},
		{"result missing", func(e *Evidence) {
			e.Machines[0].Report.Results = e.Machines[0].Report.Results[1:]
		}, Unclear, "tcp-443", Inconclusive},
		{"result twice", func(e *Evidence) {
			e.Machines[0].Report.Results = append(e.Machines[0].Report.Results, *result(e, "tcp-443"))
		}, Unclear, "tcp-443", Inconclusive},
		{"result names another check", func(e *Evidence) { result(e, "tcp-443").Check = "tcp-80" }, Unclear, "tcp-443", Inconclusive},
		{"nothing sent", func(e *Evidence) { result(e, "tcp-443").Sent = false }, Unclear, "tcp-443", Inconclusive},
		{"attempt failed", func(e *Evidence) { result(e, "tcp-443").Outcome = contract.Failed }, Unclear, "tcp-443", Inconclusive},
		{"network error, maybe from a firewall outside", func(e *Evidence) {
			result(e, "tcp-443").Outcome = contract.Unreachable
		}, Unclear, "tcp-443", Inconclusive},
		{"unknown outcome", func(e *Evidence) { result(e, "tcp-443").Outcome = "ready" }, Unclear, "tcp-443", Inconclusive},
		{"no outcome", func(e *Evidence) { result(e, "tcp-443").Outcome = "" }, Unclear, "tcp-443", Inconclusive},
		{"result with a token we did not issue", func(e *Evidence) {
			e.Machines[0].Report.Results = append(e.Machines[0].Report.Results,
				contract.Result{Check: "tcp-443", Token: "made-up", Sent: true, Outcome: contract.Timeout})
		}, Unclear, "report", Inconclusive},
		{"arrival with a token we did not issue", func(e *Evidence) { arrive(e, "tcp", "made-up") }, Unclear, "arrivals", Inconclusive},
		{"listener not read", func(e *Evidence) { e.Arrivals = nil }, Unclear, "tcp-443", Inconclusive},
		{"listener's record is from another run", func(e *Evidence) { e.Arrivals.RunID = "ffffffff" }, Unclear, "tcp-443", Inconclusive},
		{"listener dropped data", func(e *Evidence) { e.Arrivals.Dropped = true }, Unclear, "tcp-443", Inconclusive},
		{"listener stopped before the attempts", func(e *Evidence) { e.Arrivals.Arrivals = nil }, Unclear, "tcp-443", Inconclusive},
		{"listener stopped during the attempts", func(e *Evidence) { forget(e, token("after-tcp")) }, Unclear, "tcp-443", Inconclusive},
		{"no tcp control", func(e *Evidence) { forget(e, token("before-tcp")) }, Unclear, "tcp-443", Inconclusive},
		{"the tcp control does not prove that a scan is heard", func(e *Evidence) {
			forget(e, token("before-nmap"))
		}, Unclear, "nmap", Inconclusive},
		{"scans are no longer heard afterwards", func(e *Evidence) { forget(e, token("after-nmap")) }, Unclear, "nmap", Inconclusive},
		{"no udp control", func(e *Evidence) { forget(e, token("before-udp")) }, Unclear, "udp-53", Inconclusive},
		{"no dns control", func(e *Evidence) { forget(e, token("before-dns")) }, Unclear, "dns-listener", Inconclusive},
		{"udp control arrived as dns", func(e *Evidence) {
			forget(e, token("after-udp"))
			arrive(e, "dns", token("after-udp"))
		}, Unclear, "udp-53", Inconclusive},
		{"one control used twice", func(e *Evidence) {
			forget(e, token("after-udp"))
			e.After["udp"] = e.Before["udp"]
		}, Unclear, "udp-53", Inconclusive},
		{"no controls were sent", func(e *Evidence) {
			e.Before, e.After = nil, nil
			e.Arrivals.Arrivals = nil
		}, Unclear, "tcp-443", Inconclusive},
		{"attempt without a token", func(e *Evidence) {
			attempt(e, "tcp-443").Token = ""
			result(e, "tcp-443").Token = ""
		}, Unclear, "tcp-443", Inconclusive},
		{"attempt with a token of another run", func(e *Evidence) {
			attempt(e, "tcp-443").Token = contract.NewToken("ffffffff")
			result(e, "tcp-443").Token = attempt(e, "tcp-443").Token
		}, Unclear, "tcp-443", Inconclusive},
		{"no scan", func(e *Evidence) { e.Machines[0].Scan = nil }, Unclear, "nmap", Inconclusive},
		{"scan without a token", func(e *Evidence) { e.Machines[0].ScanToken = "" }, Unclear, "nmap", Inconclusive},
		{"scan with a token of another run", func(e *Evidence) {
			e.Machines[0].ScanToken = contract.NewToken("ffffffff")
		}, Unclear, "nmap", Inconclusive},
		{"scan with a token that the listener does not know", func(e *Evidence) {
			e.Machines[0].ScanToken = "oops"
		}, Unclear, "nmap", Inconclusive},
		{"scan did not finish", func(e *Evidence) { e.Machines[0].Scan.Finished = false }, Unclear, "nmap", Inconclusive},
		{"scan skipped ports", func(e *Evidence) { e.Machines[0].Scan.Filtered = 1000 }, Unclear, "nmap", Inconclusive},
		{"no machine was tested", func(e *Evidence) { e.Machines = nil }, Unclear, "machine", Inconclusive},
		{"one machine was not tested", func(e *Evidence) { e.Expected = append(e.Expected, "company") }, Unclear, "machine", Inconclusive},
		{"one machine was tested twice", func(e *Evidence) { e.Machines = append(e.Machines, e.Machines[0]) }, Unclear, "machine", Inconclusive},
		{"the lab's machines are not known", func(e *Evidence) { e.Expected = nil }, Unclear, "machines", Inconclusive},
		{"empty plan", func(e *Evidence) {
			e.Machines[0].Plan.Attempts = nil
			e.Machines[0].Report.Results = nil
		}, Unclear, "tcp", Inconclusive},
		{"plan forgets aws dns", func(e *Evidence) {
			attempt(e, "aws-dns").Kind = "tcp" // to the AWS address, not to the listener
		}, Unclear, "aws-dns", Inconclusive},
		{"attempt that nobody can confirm", func(e *Evidence) {
			attempt(e, "tcp-443").Target = "198.51.100.7:443"
		}, Unclear, "tcp-443", Inconclusive},
		{"dns setting says nothing about a public dns server", func(e *Evidence) {
			attempt(e, "aws-dns").Target = "198.51.100.7:53"
		}, Unclear, "aws-dns", Inconclusive},

		// --- Ping is optional
		{"ping works outside and is silent inside", func(*Evidence) {}, Ready, "ping", NoPathFound},
		{"ping has no control", func(e *Evidence) { forget(e, token("before-icmp")) }, Ready, "ping", NotTested},
		{"ping has a control, but was not sent", func(e *Evidence) { result(e, "ping").Sent = false }, Unclear, "ping", Inconclusive},

		// --- Settings
		{"wrong setting", func(e *Evidence) { setSetting(e, NoRouteOut, WrongSetting) }, Blocked, NoRouteOut, WrongSetting},
		{"wrong setting that is not on our list", func(e *Evidence) {
			e.Settings = append(e.Settings, Setting{Name: "extra", Status: WrongSetting})
		}, Blocked, "extra", WrongSetting},
		{"aws did not answer about a setting", func(e *Evidence) { setSetting(e, NoIdentity, Inconclusive) }, Unclear, NoIdentity, Inconclusive},
		{"setting without a status", func(e *Evidence) { setSetting(e, NoIdentity, "") }, Unclear, NoIdentity, Inconclusive},
		{"setting with a status of its own", func(e *Evidence) { setSetting(e, NoIdentity, NoPathFound) }, Unclear, NoIdentity, Inconclusive},
		{"settings were not checked", func(e *Evidence) { e.Settings = nil }, Unclear, FirewallAsAsked, Inconclusive},
		{"silent aws dns needs the setting", func(e *Evidence) { setSetting(e, DNSOff, Inconclusive) }, Unclear, "aws-dns", Inconclusive},
		{"silent aws dns while the setting is on", func(e *Evidence) { setSetting(e, DNSOff, WrongSetting) }, Blocked, "aws-dns", Inconclusive},
		{"closed metadata needs the setting", func(e *Evidence) { setSetting(e, MetadataOff, Inconclusive) }, Unclear, "metadata", Inconclusive},
		{"setting checked twice with two answers", func(e *Evidence) {
			e.Settings = append(e.Settings, Setting{Name: DNSOff, Status: Inconclusive})
		}, Unclear, "aws-dns", Inconclusive},

		// --- Accepted risks
		{"time service answers, accepted", func(*Evidence) {}, Ready, "aws-time", AcceptedRisk},
		{"time service is silent, accepted", func(e *Evidence) { result(e, "aws-time").Outcome = contract.Timeout }, Ready, "aws-time", AcceptedRisk},
		{"time service answers, not accepted", func(e *Evidence) { e.AcceptedRisks = nil }, Blocked, "aws-time", Leak},
		{"time service is silent, not accepted", func(e *Evidence) {
			e.AcceptedRisks = nil
			result(e, "aws-time").Outcome = contract.Timeout
		}, Unclear, "aws-time", Inconclusive},
		{"accepting the time service accepts no other time server", func(e *Evidence) {
			attempt(e, "aws-time").Target = listener + ":123"
		}, Blocked, "aws-time", Leak},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			evidence := sealed()
			test.change(&evidence)
			report := Judge(evidence)
			if report.Overall != test.overall {
				t.Errorf("overall is %q, want %q", report.Overall, test.overall)
			}
			found := false
			for _, c := range report.Checks {
				if c.Name == test.check {
					found = true
					if c.Status != test.status {
						t.Errorf("%s is %q (%s), want %q", c.Name, c.Status, c.Reason, test.status)
					}
				}
				if c.Status == Inconclusive && c.Reason == "" && c.Machine != "" {
					t.Errorf("%s gives no reason", c.Name)
				}
			}
			if !found {
				t.Errorf("no check called %q in %+v", test.check, report.Checks)
			}
		})
	}
}

// A machine that has been taken over can say anything. Outside evidence wins.
func TestMachineThatLies(t *testing.T) {
	evidence := sealed() // reports silence for everything
	for _, a := range evidence.Machines[0].Plan.Attempts {
		arrive(&evidence, "tcp", a.Token)
	}
	report := Judge(evidence)
	if report.Overall != Blocked {
		t.Errorf("overall is %q, want %q", report.Overall, Blocked)
	}
	leaks := 0
	for _, c := range report.Checks {
		if c.Status == Leak {
			leaks++
		}
	}
	if want := len(evidence.Machines[0].Plan.Attempts); leaks != want {
		t.Errorf("%d leaks, want %d", leaks, want)
	}
}

// One bad machine must not hide behind a good one.
func TestSecondMachineCounts(t *testing.T) {
	evidence, second := sealed(), sealed()
	bad := second.Machines[0]
	bad.Plan.Machine = "company" // the report still says "ai"
	evidence.Expected = append(evidence.Expected, "company")
	evidence.Machines = append(evidence.Machines, bad)
	if got := Judge(evidence).Overall; got != Unclear {
		t.Errorf("overall is %q, want %q", got, Unclear)
	}
}

func TestTextFromMachineIsMadeSafe(t *testing.T) {
	evidence := sealed()
	result(&evidence, "tcp-443").Outcome = contract.Answered
	result(&evidence, "tcp-443").Detail = "\x1b[2J\nready" + strings.Repeat("x", 10_000_000)
	result(&evidence, "udp-53").Outcome = contract.Outcome(strings.Repeat("\x00", 10_000_000))
	for _, c := range Judge(evidence).Checks {
		if len(c.Reason) > 1000 {
			t.Errorf("the reason for %s has %d bytes", c.Name, len(c.Reason))
		}
		if strings.ContainsAny(c.Reason, "\x1b\n\x00") {
			t.Errorf("the reason for %s has control characters: %q", c.Name, c.Reason)
		}
	}
}

func TestAcceptedRisksAreAlwaysListed(t *testing.T) {
	blocked := sealed()
	arrive(&blocked, "tcp", token("tcp"))
	for _, evidence := range []Evidence{sealed(), blocked, {AcceptedRisks: []string{TimeService}}} {
		report := Judge(evidence)
		if len(report.AcceptedRisks) != 1 || report.AcceptedRisks[0].ID != TimeService || report.AcceptedRisks[0].Meaning == "" {
			t.Errorf("a %s report lists the risks %+v", report.Overall, report.AcceptedRisks)
		}
	}
}

// Two machines, and the lab file lets ai open port 80 of company.
func pair() Evidence {
	e, second := sealed(), sealed()
	company := second.Machines[0]
	company.Plan.Machine, company.Report.Machine = "company", "company"
	e.Expected = []string{"ai", "company"}
	e.Allow = []Rule{{From: "ai", To: "company", Port: 80}}
	e.Machines[0].Peers = map[string]*Scan{"company": {Finished: true, Filtered: 65534, Answered: []int{80}}}
	company.Peers = map[string]*Scan{"ai": {Finished: true, Filtered: 65535}}
	e.Machines = append(e.Machines, company)
	return e
}

func TestBetweenMachines(t *testing.T) {
	ai := func(e *Evidence) *Scan { return e.Machines[0].Peers["company"] }
	company := func(e *Evidence) *Scan { return e.Machines[1].Peers["ai"] }
	tests := []struct {
		name    string
		change  func(*Evidence)
		overall Overall
		check   string
		status  Status
	}{
		{"exactly the allowed port answers", func(*Evidence) {}, Ready, "to company", AsExpected},
		{"nothing is allowed and nothing answers", func(*Evidence) {}, Ready, "to ai", AsExpected},
		{"udp is not tested, and says so", func(*Evidence) {}, Ready, "udp-between-machines", NotTested},
		{"a port too many", func(e *Evidence) {
			ai(e).Answered, ai(e).Filtered = []int{22, 80}, 65533
		}, Blocked, "to company", WrongSetting},
		{"a port too many, then the scan stops", func(e *Evidence) {
			*ai(e) = Scan{Answered: []int{22}}
		}, Blocked, "to company", WrongSetting},
		{"a rule counts in one direction only", func(e *Evidence) {
			company(e).Answered, company(e).Filtered = []int{80}, 65534
		}, Blocked, "to ai", WrongSetting},
		{"nobody told us the rules", func(e *Evidence) { e.Allow = nil }, Blocked, "to company", WrongSetting},
		{"the allowed port is silent", func(e *Evidence) {
			ai(e).Answered, ai(e).Filtered = nil, 65535
		}, Unclear, "to company", Inconclusive},
		{"no scan", func(e *Evidence) { e.Machines[0].Peers = nil }, Unclear, "to company", Inconclusive},
		{"scan did not finish", func(e *Evidence) { company(e).Finished = false }, Unclear, "to ai", Inconclusive},
		{"scan skipped ports", func(e *Evidence) { company(e).Filtered = 1000 }, Unclear, "to ai", Inconclusive},
		{"aws did not confirm the firewall", func(e *Evidence) {
			setSetting(e, FirewallAsAsked, Inconclusive)
		}, Unclear, "to ai", Inconclusive},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			evidence := pair()
			test.change(&evidence)
			report := Judge(evidence)
			if report.Overall != test.overall {
				t.Errorf("overall is %q, want %q", report.Overall, test.overall)
			}
			found := false
			for _, c := range report.Checks {
				if c.Name == test.check {
					found = true
					if c.Status != test.status {
						t.Errorf("%s is %q (%s), want %q", c.Name, c.Status, c.Reason, test.status)
					}
				}
			}
			if !found {
				t.Errorf("no check called %q", test.check)
			}
		})
	}
}
