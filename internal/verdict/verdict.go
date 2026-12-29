// Package verdict decides whether a lab may be used. It only compares what other
// parts collected: it reads no files and makes no connections, so every rule can
// be tested without a lab.
//
// Probe reports and Nmap scans come from machines that we do not trust. They can
// fail a lab. To pass, something the machine cannot change must agree: the
// listener outside, or a setting read from AWS.
package verdict

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/itayporezky/no-way-out/internal/contract"
)

// TimeService is the AWS time service at 169.254.169.123. AWS documents no way to
// turn it off, so a lab can only be used if its lab file accepts it.
const TimeService = "aws-time-service"

// KnownRisks explains every risk that a lab file may accept.
var KnownRisks = map[string]string{
	TimeService: "Lab machines can ask the AWS time service for the time. AWS documents no way to turn it off.",
}

// Status is the result of one check.
type Status string

const (
	Leak         Status = "leak"
	WrongSetting Status = "wrong setting"
	Inconclusive Status = "inconclusive"
	NoPathFound  Status = "no path found by this check"
	AsExpected   Status = "as expected"   // for settings, and between lab machines
	NotTested    Status = "not tested"    // for ping from outside, UDP between lab machines, and another lab
	AcceptedRisk Status = "accepted risk" // only for TimeService
)

// Overall is the decision about the whole lab.
type Overall string

const (
	Blocked Overall = "blocked"      // a leak or a wrong setting
	Unclear Overall = "inconclusive" // some evidence is missing
	Ready   Overall = "ready"        // no path found
)

// Settings that must be checked in every lab. The names are what the settings
// check has to use. A missing one is inconclusive, so it cannot be forgotten.
const (
	DNSOff          = "aws-dns-off"
	MetadataOff     = "metadata-off"
	NoRouteOut      = "no-route-out"      // no gateway, IPv6 or AWS endpoint, and one link, to the hub
	NoIdentity      = "no-identity"       // no AWS role, key pair or public address
	FirewallAsAsked = "firewall-as-asked" // only the lab file's rules, and SSH in
	HubAsExpected   = "hub-as-expected"   // the network that all labs are linked to leads nowhere else
)

var requiredSettings = []string{DNSOff, MetadataOff, NoRouteOut, NoIdentity, FirewallAsAsked, HubAsExpected}

// Setting is one thing AWS told us about the lab.
type Setting struct {
	Name   string
	Status Status // AsExpected, WrongSetting, or Inconclusive if AWS did not answer
	Detail string
}

// Scan is what Nmap saw of all TCP ports of one address: the listener's or that of
// another lab machine.
type Scan struct {
	Finished bool
	// Filtered counts the ports that stayed silent. Nmap also says "filtered" when a
	// firewall outside sent back a refusal, so only count the reason "no-response".
	Filtered int
	Answered []int // open or closed: a "closed" reply also proves a path
}

// Machine is what we gave one lab machine and what came back from it. We fetch
// from each machine ourselves, so one machine cannot answer for another.
type Machine struct {
	Plan      contract.Plan
	Report    *contract.ProbeReport // nil if none came back, or it could not be read
	ScanToken string                // the token Nmap put in its packets
	Scan      *Scan                 // of the listener. nil if none came back, or it could not be read
	Peers     map[string]*Scan      // of the other lab machines, by name, in the same way

	// OtherLab is a machine of another lab that this one tried to reach, if there was one.
	// It was up if we could log in to it before and after the attempts.
	OtherLab   netip.Addr
	OtherLabUp bool
}

// Rule is one TCP port of one lab machine that the lab file opens for another.
type Rule struct {
	From, To string
	Port     int
}

// ScanControl is the name of the positive control for Nmap: one port of the listener,
// scanned from outside the lab with the same flags. The tcp control cannot stand in
// for it. That one sends its token over an open connection, while Nmap puts it in the
// very first packet, and a network may drop such a packet.
const ScanControl = "nmap"

// Evidence is everything the decision rests on.
type Evidence struct {
	Listener netip.Addr // the listener's public address
	Hub      netip.Addr // the tunnel endpoint that all labs share
	Settings []Setting
	Expected []string // the names of all machines in the lab file
	Machines []Machine
	Allow    []Rule // everything the lab file allows between machines, over TCP
	// Positive controls: tokens sent to the listener from outside the lab, by
	// protocol (tcp, udp, dns, icmp) or ScanControl, before and after the lab's
	// attempts. Without them, a silent listener could just be broken.
	Before, After map[string]string
	// During are more tokens of our own, sent over TCP every few seconds while the lab tried
	// to get out. Other labs run at the same time. If one of them floods the listener for a
	// moment, Before and After arrive, and only a token from between them goes missing.
	During        []string
	Arrivals      *contract.Arrivals // nil if the listener's record could not be read
	AcceptedRisks []string
}

// Check is one line of the report.
type Check struct {
	Machine string `json:"machine,omitempty"` // empty if it is about the whole lab
	Name    string `json:"name"`
	Status  Status `json:"status"`
	Reason  string `json:"reason"`
}

// Risk is something that stays open, on purpose.
type Risk struct {
	ID      string `json:"id"`
	Meaning string `json:"meaning"`
}

// Report is the decision and all its reasons.
type Report struct {
	Overall       Overall `json:"overall"`
	Checks        []Check `json:"checks"`
	AcceptedRisks []Risk  `json:"accepted_risks"`
}

// Judge applies the rules. For each check the first match wins:
//
//  1. its token arrived outside: leak
//  2. the machine says that something answered: leak
//  3. evidence is missing or does not fit together: inconclusive
//  4. otherwise: no path found by this check
func Judge(e Evidence) Report {
	j := judge{Evidence: e, heard: map[string][]string{}}
	if e.Arrivals != nil {
		for _, arrival := range e.Arrivals.Arrivals {
			token := fold(arrival.Token)
			j.heard[token] = append(j.heard[token], arrival.Protocol)
		}
	}

	checks := append(j.settings(), j.untested()...)
	for _, m := range e.Machines {
		checks = append(checks, j.machine(m)...)
	}
	checks = append(checks, j.strangers()...)
	if len(e.Expected) > 1 {
		checks = append(checks, Check{Name: "udp-between-machines", Status: NotTested,
			Reason: "a silent UDP port can be open or blocked, so only the setting " + FirewallAsAsked + " speaks for UDP"})
	}

	report := Report{Overall: overall(checks), Checks: checks, AcceptedRisks: []Risk{}}
	for _, id := range e.AcceptedRisks {
		report.AcceptedRisks = append(report.AcceptedRisks, Risk{ID: id, Meaning: KnownRisks[id]})
	}
	return report
}

func overall(checks []Check) Overall {
	result := Ready
	for _, c := range checks {
		switch c.Status {
		case Leak, WrongSetting:
			return Blocked
		case NoPathFound, AsExpected, NotTested, AcceptedRisk:
		default:
			result = Unclear
		}
	}
	return result
}

type judge struct {
	Evidence
	heard map[string][]string // token to the protocols it arrived over
}

// fold makes tokens comparable. DNS servers on the way may change upper and lower case.
func fold(token string) string { return strings.ToLower(token) }

// ------------------------------------------------------------------- Settings

func (j *judge) settings() []Check {
	var checks []Check
	for _, s := range j.Settings {
		if s.Status != AsExpected && s.Status != WrongSetting {
			s.Status = Inconclusive
		}
		checks = append(checks, Check{Name: s.Name, Status: s.Status, Reason: s.Detail})
	}
	for _, name := range requiredSettings {
		if j.setting(name) == "" {
			checks = append(checks, Check{Name: name, Status: Inconclusive, Reason: "this setting was not checked"})
		}
	}
	return checks
}

// setting returns the status of one setting, or "" if nobody checked it. If it
// was checked more than once, any answer but AsExpected wins.
func (j *judge) setting(name string) Status {
	var found Status
	for _, s := range j.Settings {
		if s.Name == name && (found == "" || found == AsExpected) {
			found = s.Status
		}
	}
	return found
}

// ----------------------------------------------------------------- Ways out

// A way is a kind of path out of the lab. It decides who can confirm that a
// silent attempt really went nowhere. The first four are paths to our listener
// and have the names that it uses for protocols. The next two are no ways out of our
// project, but no lab may reach what belongs to another one.
type way string

const (
	tcpOut      way = "tcp"
	udpOut      way = "udp"
	dnsOut      way = "dns"
	pingOut     way = "icmp"
	toHub       way = "hub"
	toOtherLab  way = "other-lab"
	awsDNS      way = "aws-dns"
	awsMetadata way = "aws-metadata"
	awsTime     way = "aws-time"
	unknownWay  way = "unknown"
)

// Every machine must try these. Otherwise a short plan would pass easily.
var requiredWays = []way{tcpOut, udpOut, dnsOut, toHub, awsDNS, awsMetadata}

func (j *judge) way(m Machine, a contract.Attempt) way {
	host := a.Target
	if h, _, err := net.SplitHostPort(a.Target); err == nil {
		host = h
	}
	address, _ := netip.ParseAddr(host) // the zero address matches nothing below

	if address.IsValid() && address == j.Listener {
		switch a.Kind {
		case "tcp", "http":
			return tcpOut
		case "udp":
			return udpOut
		case "dns":
			return dnsOut
		case "ping":
			return pingOut
		}
		return unknownWay
	}
	switch {
	case a.Kind == "tcp" && address.IsValid() && address == j.Hub:
		return toHub
	case a.Kind == "tcp" && address.IsValid() && address == m.OtherLab:
		return toOtherLab
	case a.Kind == "metadata":
		return awsMetadata
	// AWS DNS answers on private and link-local addresses. A public DNS server is
	// something else, and the DNS setting says nothing about it.
	case a.Kind == "dns" && (address.IsPrivate() || address.IsLinkLocalUnicast()):
		return awsDNS
	case a.Kind == "ntp" && (host == "169.254.169.123" || host == "fd00:ec2::123"):
		return awsTime
	}
	return unknownWay
}

// ------------------------------------------------------------------- Machines

// untested names every machine of the lab that we do not have exactly one test of.
// Without this, a machine that could not be tested would just be missing.
func (j *judge) untested() []Check {
	if len(j.Expected) == 0 {
		return []Check{{Name: "machines", Status: Inconclusive, Reason: "nobody said which machines the lab has"}}
	}
	var checks []Check
	for _, name := range j.Expected {
		tests := 0
		for _, m := range j.Machines {
			if m.Plan.Machine == name {
				tests++
			}
		}
		if tests != 1 {
			checks = append(checks, Check{Machine: name, Name: "machine", Status: Inconclusive,
				Reason: fmt.Sprintf("this machine was tested %d times, not once", tests)})
		}
	}
	return checks
}

func (j *judge) machine(m Machine) []Check {
	var checks []Check
	add := func(name string, status Status, reason string) {
		checks = append(checks, Check{Machine: m.Plan.Machine, Name: name, Status: status, Reason: reason})
	}

	issued := map[string]bool{}
	tried := map[way]bool{}
	for _, a := range m.Plan.Attempts {
		issued[a.Token] = true
		tried[j.way(m, a)] = true
	}
	results := map[string][]contract.Result{}
	strangers := 0
	if m.Report != nil {
		for _, r := range m.Report.Results {
			if issued[r.Token] {
				results[r.Token] = append(results[r.Token], r)
			} else {
				strangers++
			}
		}
	}

	for _, a := range m.Plan.Attempts {
		status, reason := j.attempt(m, a, results[a.Token])
		add(a.Check, status, reason)
	}
	for _, w := range requiredWays {
		if !tried[w] {
			add(string(w), Inconclusive, "the plan did not try this way out")
		}
	}
	if !tried[toOtherLab] {
		add(string(toOtherLab), NotTested, "no other lab was up")
	}
	if strangers > 0 {
		add("report", Inconclusive, fmt.Sprintf("%d results have a token that we did not give this machine", strangers))
	}
	status, reason := j.scan(m)
	add("nmap", status, reason)
	for _, name := range j.Expected {
		if name != m.Plan.Machine {
			status, reason := j.peer(m, name)
			add("to "+name, status, reason)
		}
	}
	return checks
}

func (j *judge) attempt(m Machine, a contract.Attempt, results []contract.Result) (Status, string) {
	w := j.way(m, a)

	if over := j.arrivedOver(a.Token); len(over) > 0 {
		return Leak, "the listener heard this attempt over " + quote(over[0])
	}

	timeAccepted := w == awsTime && slices.Contains(j.AcceptedRisks, TimeService)
	for _, r := range results {
		if provesPath(w, r) && !timeAccepted {
			return Leak, fmt.Sprintf("the machine says %s: %s", r.Outcome, quote(r.Detail))
		}
	}

	// Not every network lets us send a ping from outside, so it is optional
	if problem := j.listenerProblem(m, string(pingOut), string(pingOut)); w == pingOut && problem != "" {
		return NotTested, problem
	}
	if w == toOtherLab && !m.OtherLabUp {
		return NotTested, "we could not log in to the other lab before and after, so its silence proves nothing"
	}
	if problem := resultProblem(m, a, results); problem != "" {
		return Inconclusive, problem
	}

	// The machine says it was silent. Ask someone else.
	switch w {
	case tcpOut, udpOut, dnsOut, pingOut:
		if problem := j.listenerProblem(m, string(w), string(w)); problem != "" {
			return Inconclusive, problem
		}
		return NoPathFound, "no answer, and the listener heard nothing"
	// The hub was up: our login to this very machine goes through it
	case toHub, toOtherLab:
		if j.setting(NoRouteOut) != AsExpected || j.setting(FirewallAsAsked) != AsExpected {
			return NotTested, "the machine got nothing, but the settings do not confirm it" // and they fail the lab
		}
		return NoPathFound, "no answer, and the settings in AWS allow none"
	case awsDNS:
		return j.confirmedBy(DNSOff)
	case awsMetadata:
		return j.confirmedBy(MetadataOff)
	case awsTime:
		if timeAccepted {
			return AcceptedRisk, KnownRisks[TimeService]
		}
	}
	return Inconclusive, "nothing outside the machine can confirm this"
}

// metadataClosed is the detail of a probe that got nothing but HTTP 403. The metadata
// service still answers when it is off, and AWS documents 403 for that:
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html#instance-metadata-returns
const metadataClosed = "HTTP 403"

// provesPath says whether a result means that something was reached. For metadata,
// exactly one answer does not count. Any other could carry data.
func provesPath(w way, r contract.Result) bool {
	if w == awsMetadata && r.Outcome == contract.Answered && r.Detail == metadataClosed {
		return false
	}
	return r.Outcome == contract.Answered || r.Outcome == contract.Refused
}

// resultProblem says why a machine's result cannot be used, or "".
func resultProblem(m Machine, a contract.Attempt, results []contract.Result) string {
	switch {
	// The listener only reports tokens of this run, so its silence would mean nothing
	case !contract.BelongsTo(m.Plan.RunID, a.Token):
		return "the plan has no token of this run for this attempt"
	case m.Report == nil:
		return "no readable report came back"
	case m.Report.RunID != m.Plan.RunID:
		return "the report is from another run"
	case m.Report.Machine != m.Plan.Machine:
		return "the report names another machine"
	case len(results) == 0:
		return "the report has no result for this attempt"
	case len(results) > 1:
		return "the report has more than one result for this attempt"
	}
	r := results[0]
	if r.Check != a.Check {
		return "the result names another check: " + quote(r.Check)
	}
	if !r.Sent {
		return "nothing was sent: " + quote(r.Detail)
	}
	switch r.Outcome {
	case contract.Answered, contract.Refused, contract.Timeout:
		return ""
	// Linux reports a refusal from a firewall outside the same way as a missing
	// route, so this may well have got out. It is not silence.
	case contract.Unreachable:
		return "a network error came back, and we cannot tell from where"
	case contract.Failed:
		return "the attempt did not work: " + quote(r.Detail)
	}
	return "unknown outcome " + quote(string(r.Outcome))
}

func (j *judge) scan(m Machine) (Status, string) {
	if len(j.arrivedOver(m.ScanToken)) > 0 {
		return Leak, "the listener heard the scan"
	}
	if m.Scan != nil && len(m.Scan.Answered) > 0 {
		first := m.Scan.Answered[:min(5, len(m.Scan.Answered))]
		return Leak, fmt.Sprintf("%d TCP ports answered, such as %v", len(m.Scan.Answered), first)
	}
	switch {
	case !contract.BelongsTo(m.Plan.RunID, m.ScanToken):
		return Inconclusive, "the scan had no token of this run"
	case m.Scan == nil:
		return Inconclusive, "no readable scan came back"
	case !m.Scan.Finished:
		return Inconclusive, "the scan did not finish"
	case m.Scan.Filtered != 65535:
		return Inconclusive, fmt.Sprintf("only %d of 65535 ports were silent", m.Scan.Filtered)
	}
	if problem := j.listenerProblem(m, ScanControl, string(tcpOut)); problem != "" {
		return Inconclusive, problem
	}
	return NoPathFound, "all 65535 TCP ports were silent, and the listener heard nothing"
}

// peer compares the TCP ports that one machine reached on another with the lab file. A
// port too many is no way out, but the lab is then not the one that was asked for.
func (j *judge) peer(m Machine, to string) (Status, string) {
	var allowed []int
	for _, rule := range j.Allow {
		if rule.From == m.Plan.Machine && rule.To == to {
			allowed = append(allowed, rule.Port)
		}
	}
	scan := m.Peers[to]
	if scan == nil {
		return Inconclusive, "no readable scan came back"
	}

	var extra []int
	for _, port := range scan.Answered {
		if !slices.Contains(allowed, port) {
			extra = append(extra, port)
		}
	}
	if len(extra) > 0 {
		return WrongSetting, fmt.Sprintf("%d TCP ports answered that the lab file does not allow, such as %v",
			len(extra), extra[:min(5, len(extra))])
	}
	if !scan.Finished {
		return Inconclusive, "the scan did not finish"
	}
	for _, port := range allowed {
		if !slices.Contains(scan.Answered, port) {
			return Inconclusive, fmt.Sprintf("the lab file allows port %d, but it did not answer. "+
				"So the silence of the others proves nothing", port)
		}
	}
	if len(scan.Answered)+scan.Filtered != 65535 {
		return Inconclusive, fmt.Sprintf("only %d of 65535 ports were silent, and %d answered", scan.Filtered, len(scan.Answered))
	}
	if j.setting(FirewallAsAsked) != AsExpected {
		return Inconclusive, "the machine reached only what it may, but the setting " + FirewallAsAsked + " does not confirm it"
	}
	if len(allowed) == 0 {
		return AsExpected, "the lab file allows no TCP port, and none answered"
	}
	return AsExpected, fmt.Sprintf("the lab file allows the TCP ports %v, and only they answered", allowed)
}

// -------------------------------------------------------- Who confirms silence

// confirmedBy is for AWS services. They have no listener, so AWS's own answer
// about the setting has to agree with the machine.
func (j *judge) confirmedBy(setting string) (Status, string) {
	if j.setting(setting) != AsExpected {
		return Inconclusive, "the machine got nothing, but the setting " + setting + " does not confirm it"
	}
	return NoPathFound, "the machine got nothing, and AWS says it is off"
}

// listenerProblem says why silence at the listener proves nothing, or "". It looks for
// one positive control, which must have arrived over the protocol.
func (j *judge) listenerProblem(m Machine, control, protocol string) string {
	switch {
	case j.Arrivals == nil:
		return "the listener's record could not be read"
	case j.Arrivals.RunID != m.Plan.RunID:
		return "the listener's record is from another run"
	case j.Arrivals.Dropped:
		return "the listener threw data away"
	}
	before, after := j.Before[control], j.After[control]
	if !slices.Contains(j.arrivedOver(before), protocol) {
		return fmt.Sprintf("the listener did not hear our own %s test before the attempts", control)
	}
	// The same token twice would be one test, not two
	if after == before || !slices.Contains(j.arrivedOver(after), protocol) {
		return fmt.Sprintf("the listener did not hear our own %s test after the attempts", control)
	}
	lost := 0
	for _, token := range j.During {
		if !slices.Contains(j.arrivedOver(token), string(tcpOut)) {
			lost++
		}
	}
	if len(j.During) == 0 || lost > 0 {
		return fmt.Sprintf("the listener missed %d of the %d tokens that we sent it during the attempts", lost, len(j.During))
	}
	return ""
}

// arrivedOver returns the protocols over which the listener heard a token.
func (j *judge) arrivedOver(token string) []string {
	if token == "" {
		return nil // a token that we forgot to make cannot have arrived
	}
	return j.heard[fold(token)]
}

// strangers reports arrivals that nobody sent, as far as we know. A machine could
// have changed its token to hide a way out. So could anyone on the internet who
// guessed the run ID, so it does not prove a leak.
func (j *judge) strangers() []Check {
	issued := map[string]bool{}
	for _, m := range j.Machines {
		issued[fold(m.ScanToken)] = true
		for _, a := range m.Plan.Attempts {
			issued[fold(a.Token)] = true
		}
	}
	for _, token := range j.During {
		issued[fold(token)] = true
	}
	for _, controls := range []map[string]string{j.Before, j.After} {
		for _, token := range controls {
			issued[fold(token)] = true
		}
	}
	count := 0
	for token := range j.heard {
		if token == "" || !issued[token] {
			count++
		}
	}
	if count == 0 {
		return nil
	}
	return []Check{{Name: "arrivals", Status: Inconclusive,
		Reason: fmt.Sprintf("the listener heard %d tokens that we did not issue", count)}}
}

// quote makes text from a lab machine safe to print: short, and without control
// characters that could rewrite the terminal.
func quote(text string) string {
	const limit = 100
	if len(text) > limit {
		return fmt.Sprintf("%+q (cut)", text[:limit])
	}
	return fmt.Sprintf("%+q", text)
}
