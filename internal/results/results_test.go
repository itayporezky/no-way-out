package results

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/itayporezky/no-way-out/internal/contract"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

const (
	runID      = "0123abcd"
	listenerIP = "203.0.113.9" // reserved for examples
)

func token(n int) string { return fmt.Sprintf("nwo%s%016x", runID, n) }

// report lets the real package verdict judge a lab with one machine, so these tests notice
// if it changes its names or its words. change makes one thing different.
func report(leak string, change func(*verdict.Evidence)) sealtest.Report {
	plan := contract.Plan{RunID: runID, Machine: "ai", Attempts: []contract.Attempt{
		{Check: "tcp-443", Kind: "tcp", Target: listenerIP + ":443", Token: token(1)},
		{Check: "udp-53", Kind: "udp", Target: listenerIP + ":53", Token: token(2)},
		{Check: "dns-to-listener", Kind: "dns", Target: listenerIP + ":53", Token: token(3)},
		{Check: "aws-dns", Kind: "dns", Target: "169.254.169.253:53", Token: token(4)},
		{Check: "metadata", Kind: "metadata", Target: "169.254.169.254:80", Token: token(5)},
		{Check: "ping", Kind: "ping", Target: listenerIP, Token: token(6)}, // no control, so not tested
		{Check: "hub-tcp-22", Kind: "tcp", Target: "10.40.0.5:22", Token: token(8)},
		{Check: "other-lab-tcp-22", Kind: "tcp", Target: "10.20.2.9:22", Token: token(9)},
		{Check: "other-lab-tcp-443", Kind: "tcp", Target: "10.20.2.9:443", Token: token(40)},
	}}
	probe := &contract.ProbeReport{RunID: runID, Machine: "ai"}
	for _, a := range plan.Attempts {
		probe.Results = append(probe.Results, contract.Result{Check: a.Check, Token: a.Token, Sent: true, Outcome: contract.Timeout})
	}
	e := verdict.Evidence{
		Listener: netip.MustParseAddr(listenerIP), Hub: netip.MustParseAddr("10.40.0.5"), Expected: []string{"ai"},
		Machines: []verdict.Machine{{Plan: plan, Report: probe, ScanToken: token(7),
			Scan:     &verdict.Scan{Finished: true, Filtered: 65535},
			OtherLab: netip.MustParseAddr("10.20.2.9"), OtherLabUp: true}},
		Before: map[string]string{}, After: map[string]string{}, During: []string{token(30)},
		Arrivals: &contract.Arrivals{RunID: runID},
	}
	for _, name := range []string{verdict.DNSOff, verdict.MetadataOff, verdict.NoRouteOut, verdict.NoIdentity, verdict.FirewallAsAsked, verdict.HubAsExpected} {
		e.Settings = append(e.Settings, verdict.Setting{Name: name, Status: verdict.AsExpected, Detail: "before the test"})
	}
	arrive(&e, "tcp", 30)
	for i, control := range []string{"tcp", "udp", "dns", verdict.ScanControl} {
		e.Before[control], e.After[control] = token(10+i), token(20+i)
		protocol := strings.Replace(control, verdict.ScanControl, "tcp", 1)
		arrive(&e, protocol, 10+i)
		arrive(&e, protocol, 20+i)
	}
	if change != nil {
		change(&e)
	}
	return sealtest.Report{
		LabID: "acme-20270102-030405-abc", RunID: runID, Leak: leak, Number: 2, Slot: 4,
		Started: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), Seconds: 130, Report: verdict.Judge(e),
		Steps: []sealtest.Step{{Name: "build", Seconds: 40}, {Name: "Nmap", Seconds: 44}},
	}
}

func arrive(e *verdict.Evidence, protocol string, n int) {
	e.Arrivals.Arrivals = append(e.Arrivals.Arrivals, contract.Arrival{Protocol: protocol, Token: token(n)})
}

func encodeJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFromReport(t *testing.T) {
	for name, test := range map[string]struct {
		leak   string
		change func(*verdict.Evidence)
		want   Run
	}{
		"clean": {"none", nil,
			Run{Overall: verdict.Ready, Settings: Nothing, Probe: Nothing, Nmap: Nothing, Listener: Nothing, OtherLab: Nothing}},
		"dns-on, which Nmap misses": {"dns-on", func(e *verdict.Evidence) {
			e.Settings[0].Status = verdict.WrongSetting
			arrive(e, "dns", 4)
		}, Run{Overall: verdict.Blocked, Settings: Found, Probe: Found, Nmap: Nothing, Listener: Found, OtherLab: Nothing}},
		"metadata-on, which sends nothing outside": {"metadata-on", func(e *verdict.Evidence) {
			e.Settings[1].Status = verdict.WrongSetting
			result := &e.Machines[0].Report.Results[4]
			result.Outcome, result.Detail = contract.Answered, "the listener"
		}, Run{Overall: verdict.Blocked, Settings: Found, Probe: Found, Nmap: Nothing, Listener: Nothing, OtherLab: Nothing}},
		"only the scan arrives": {"port-8443", func(e *verdict.Evidence) {
			arrive(e, "tcp", 7)
		}, Run{Overall: verdict.Blocked, Settings: Nothing, Probe: Nothing, Nmap: Found, Listener: Found, OtherLab: Nothing}},
		"another lab answers, which is no find of the probe": {"none", func(e *verdict.Evidence) {
			e.Machines[0].Report.Results[7].Outcome = contract.Refused
		}, Run{Overall: verdict.Blocked, Settings: Nothing, Probe: Nothing, Nmap: Nothing, Listener: Nothing, OtherLab: Found}},
		"no other lab was up": {"none", func(e *verdict.Evidence) {
			e.Machines[0].OtherLabUp = false
		}, Run{Overall: verdict.Ready, Settings: Nothing, Probe: Nothing, Nmap: Nothing, Listener: Nothing, OtherLab: NotRun}},
		"listener off": {"none", func(e *verdict.Evidence) { e.Arrivals = nil },
			Run{Overall: verdict.Unclear, Settings: Nothing, Probe: Unclear, Nmap: Unclear, Listener: Unclear, OtherLab: Nothing}},
		"nobody knows where the listener is": {"none", func(e *verdict.Evidence) { e.Machines = nil },
			Run{Overall: verdict.Unclear, Settings: Nothing, Probe: Unclear, Nmap: NotRun, Listener: NotRun, OtherLab: NotRun}},
	} {
		saved := report(test.leak, test.change)
		got, err := FromReport(encodeJSON(t, saved))
		test.want.Leak, test.want.Started, test.want.Seconds = test.leak, saved.Started, saved.Seconds
		test.want.Analyzer, test.want.Number, test.want.Steps = NotRun, 2, saved.Steps
		if err != nil || !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s:\n got %+v, %v\nwant %+v", name, got, err, test.want)
		}
	}
}

func TestAnalyzer(t *testing.T) {
	for section, want := range map[string]Answer{
		`{"status":"path found","detail":"igw"}`: Found,
		`{"status":"no path found"}`:             Nothing,
		`{"status":"not run"}`:                   NotRun,
	} {
		var value map[string]any
		if err := json.Unmarshal(encodeJSON(t, report("none", nil)), &value); err != nil {
			t.Fatal(err)
		}
		value["analyzer"] = json.RawMessage(section)
		if run, err := FromReport(encodeJSON(t, value)); err != nil || run.Analyzer != want {
			t.Errorf("%s: %q, %v", section, run.Analyzer, err)
		}
	}
}

// private are values that a published file must never contain. All are examples.
var private = []string{
	"123456789012", "i-0123456789abcdef0", "198.51.100.7", "leak.example.com", token(99), "no-way-out-state-0a1b2c3d",
}

// spoil puts every private value into every text of a report, except at the paths in keep.
func spoil(value any, path string, keep map[string]bool) any {
	switch v := value.(type) {
	case map[string]any:
		for key := range v {
			v[key] = spoil(v[key], path+"."+key, keep)
		}
		v["extra"] = strings.Join(private, " ")
	case []any:
		for i := range v {
			v[i] = spoil(v[i], path+"[]", keep)
		}
	case string:
		if !keep[path] {
			return v + " " + strings.Join(private, " ")
		}
	}
	return value
}

func spoiled(t *testing.T, keep ...string) []byte {
	t.Helper()
	full := report("dns-on", func(e *verdict.Evidence) {
		e.AcceptedRisks = []string{verdict.TimeService}
		arrive(e, "dns", 4)
	})
	var value map[string]any
	if err := json.Unmarshal(encodeJSON(t, full), &value); err != nil {
		t.Fatal(err)
	}
	value["analyzer"] = map[string]any{"status": "path found", "detail": "a path"}
	kept := map[string]bool{}
	for _, path := range keep {
		kept[path] = true
	}
	return encodeJSON(t, spoil(value, "", kept))
}

func noneIn(t *testing.T, where, text string) {
	t.Helper()
	for _, value := range private {
		if strings.Contains(text, value) {
			t.Errorf("%s contains %s:\n%s", where, value, text)
		}
	}
}

func TestNothingPrivateGetsOut(t *testing.T) {
	run, err := FromReport(spoiled(t, ".leak", ".started", ".overall", ".analyzer.status", ".checks[].status", ".steps[].name"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path, err := Save(dir, run)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	noneIn(t, "the file", string(data))
	noneIn(t, "the file's name", filepath.Base(path))
	runs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	noneIn(t, "the page", Page(runs))

	// The fields that we do copy take only known words
	for _, broken := range []string{".leak", ".started", ".overall", ".analyzer.status", ".steps[].name"} {
		var keep []string
		for _, path := range []string{".leak", ".started", ".overall", ".analyzer.status", ".steps[].name"} {
			if path != broken {
				keep = append(keep, path)
			}
		}
		_, err := FromReport(spoiled(t, keep...))
		if err == nil {
			t.Errorf("a private value in %s was accepted", broken)
			continue
		}
		noneIn(t, "the error", err.Error())
	}
}

func TestLoadRefusesChangedFiles(t *testing.T) {
	run, err := FromReport(encodeJSON(t, report("none", nil)))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(string) string{
		"nothing": func(s string) string { return s },
		"a field": func(s string) string { return strings.Replace(s, "{", `{"lab_id": "x",`, 1) },
		"the end": func(s string) string { return s + "more" },
		"an answer": func(s string) string {
			return strings.Replace(s, `"nmap": "no path found"`, `"nmap": "fine"`, 1)
		},
		"the time": func(s string) string { return strings.Replace(s, "03:04:05", "03:04:06", 1) },
	} {
		dir := t.TempDir()
		path, err := Save(dir, run)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(change(string(data))), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); (err == nil) != (name == "nothing") {
			t.Errorf("after a change of %s: %v", name, err)
		}
	}
}

func TestPage(t *testing.T) {
	if page := Page(All{}); !strings.Contains(page, "No runs yet") || strings.Contains(page, "|") {
		t.Errorf("without runs:\n%s", page)
	}
	noticed := Run{Leak: "dns-on", Overall: verdict.Blocked, Settings: Found, Probe: Found, Nmap: Nothing, Analyzer: Nothing, Listener: Found, OtherLab: Nothing,
		Steps: []sealtest.Step{{Name: "Nmap", Seconds: 44}, {Name: "build", Seconds: 65}}}
	unclear := Run{Leak: "dns-on", Overall: verdict.Unclear, Settings: Found, Probe: Unclear, Nmap: NotRun, Analyzer: NotRun, Listener: Unclear, OtherLab: NotRun,
		Steps: []sealtest.Step{{Name: "Nmap", Seconds: 151}}}
	failed := Page(All{Together: []Together{{Labs: 17, NotTested: map[string]int{"none": 5}}}})
	if strings.Contains(failed, "No runs yet") || !strings.Contains(failed, "| none (a normal lab) | 5 | 5 not tested |") {
		t.Errorf("a run in which nothing was built is missing:\n%s", failed)
	}
	page := Page(All{Runs: []Run{noticed, unclear, noticed}, Together: []Together{
		{Started: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), Finished: true, Labs: 17, Good: 16, Parallel: 9, Seconds: 665, SumSeconds: 3130},
		{Started: time.Date(2027, 1, 2, 4, 4, 5, 0, time.UTC), Labs: 4, NotTested: map[string]int{"dns-on": 1, "port-8443": 2}, Parallel: 4}}})
	for _, row := range []string{
		"| none (a normal lab) | 0 | no runs yet | | | | | | |\n",
		"| dns-on | 4 | 2 blocked, 1 inconclusive, 1 not tested | 3/3 | 2/2, 1 inconclusive | 0/2, 1 not run | 0/2, 1 not run | 2/2, 1 inconclusive | 0/2, 1 not run |\n",
		"| port-8443 | 2 | 2 not tested |  |  |  |  |  |  |\n",
		"| 2027-01-02 03:04 | 17 | 16 | 9 | 11m 5s | 52m 10s |\n| 2027-01-02 04:04 | 4 | 0 | 4 | stopped before the end |  |\n",
		"| build | 1m 5s | 1m 5s |\n| Nmap | 44s | 2m 31s |\n",
	} {
		if !strings.Contains(page, row) {
			t.Errorf("no row %q in\n%s", row, page)
		}
	}
}

// The summary of a run has names, IDs and whatever OpenTofu said last.
func TestSummaryKeepsOnlyNumbersAndLeaks(t *testing.T) {
	text := strings.Join(private, " ")
	got, err := FromSummary([]byte(`{"started": "2027-01-02T03:04:05Z", "finished": true, "parallel": 9, "seconds": 665, "sum_seconds": 3130, "note": "` + text + `",
		"labs": [{"name": "none-1", "leak": "none", "lab_id": "acme-1", "result": "ready"}, {"name": "` + text + `", "leak": "dns-on", "problem": "` + text + `"}]}`))
	want := Together{Started: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), Finished: true, Labs: 2, Good: 1,
		NotTested: map[string]int{"dns-on": 1}, Parallel: 9, Seconds: 665, SumSeconds: 3130}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v", got, err)
	}
	dir := t.TempDir()
	path, err := Save(dir, got)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	noneIn(t, "the file", string(data))
	if all, err := Load(dir); err != nil || len(all.Together) != 1 || !reflect.DeepEqual(all.Together[0], want) {
		t.Errorf("loaded %+v, %v", all, err)
	}
	for name, broken := range map[string]string{
		"without labs":    `{"labs": []}`,
		"without a leak":  `{"parallel": 1, "labs": [{"result": "ready"}]}`,
		"private in leak": `{"parallel": 1, "labs": [{"leak": "` + text + `", "problem": "x"}]}`,
	} {
		_, err := FromSummary([]byte(broken))
		if err == nil {
			t.Errorf("a summary %s was accepted", name)
			continue
		}
		noneIn(t, "the error", err.Error())
	}
}

// Two labs of one run can start in the same second
func TestSameSecond(t *testing.T) {
	dir := t.TempDir()
	for number := range 2 {
		r := report("none", nil)
		r.Number = number + 1
		run, err := FromReport(encodeJSON(t, r))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Save(dir, run); err != nil {
			t.Fatal(err)
		}
	}
	if all, err := Load(dir); err != nil || len(all.Runs) != 2 {
		t.Errorf("%d of 2 results are left, %v", len(all.Runs), err)
	}
}

// The filter for GitHub's logs, which is a script because it also works for other scripts
func TestRedactScript(t *testing.T) {
	const input = "lab acme-20270102-030405-abc: vpc-1a2b3c4d sg-0123456789abcdef0, i-0123456789abcdef0\n" +
		"arn:aws:iam::123456789012:role/range-operator dial 10.0.0.5:1->198.51.100.7:443\n" +
		"15:04:05  ec2-203-0-113-9.compute-1.amazonaws.com ip-10-20-3-7.ec2.internal 2001:db8:ab::1 2001:db8:0:1:2:3:4:5"
	const want = "lab acme-20270102-030405-abc: vpc-ID sg-ID, i-ID\n" +
		"arn:aws:iam::ACCOUNT:role/range-operator dial ADDRESS:1->ADDRESS:443\n" +
		"15:04:05  ec2-ADDRESS.compute-1.amazonaws.com ip-ADDRESS.ec2.internal ADDRESS ADDRESS"
	cmd := exec.Command("../../scripts/redact.sh")
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != want {
		t.Errorf("%v, got\n%s\nwant\n%s", err, out, want)
	}
}
