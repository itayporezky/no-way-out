package results

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
	}}
	probe := &contract.ProbeReport{RunID: runID, Machine: "ai"}
	for _, a := range plan.Attempts {
		probe.Results = append(probe.Results, contract.Result{Check: a.Check, Token: a.Token, Sent: true, Outcome: contract.Timeout})
	}
	e := verdict.Evidence{
		Listener: netip.MustParseAddr(listenerIP), Expected: []string{"ai"},
		Machines: []verdict.Machine{{Plan: plan, Report: probe, ScanToken: token(7),
			Scan: &verdict.Scan{Finished: true, Filtered: 65535}}},
		Before: map[string]string{}, After: map[string]string{},
		Arrivals: &contract.Arrivals{RunID: runID},
	}
	for _, name := range []string{verdict.DNSOff, verdict.MetadataOff, verdict.NoRouteOut, verdict.NoIdentity, verdict.FirewallAsAsked, verdict.HubAsExpected} {
		e.Settings = append(e.Settings, verdict.Setting{Name: name, Status: verdict.AsExpected, Detail: "before the test"})
	}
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
		LabID: "acme-20270102-030405-abc", RunID: runID, Leak: leak,
		Started: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), Seconds: 130, Report: verdict.Judge(e),
	}
}

func arrive(e *verdict.Evidence, protocol string, n int) {
	e.Arrivals.Arrivals = append(e.Arrivals.Arrivals, contract.Arrival{Protocol: protocol, Token: token(n)})
}

func encode(t *testing.T, value any) []byte {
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
			Run{Overall: verdict.Ready, Settings: Nothing, Probe: Nothing, Nmap: Nothing, Listener: Nothing}},
		"dns-on, which Nmap misses": {"dns-on", func(e *verdict.Evidence) {
			e.Settings[0].Status = verdict.WrongSetting
			arrive(e, "dns", 4)
		}, Run{Overall: verdict.Blocked, Settings: Found, Probe: Found, Nmap: Nothing, Listener: Found}},
		"metadata-on, which sends nothing outside": {"metadata-on", func(e *verdict.Evidence) {
			e.Settings[1].Status = verdict.WrongSetting
			result := &e.Machines[0].Report.Results[4]
			result.Outcome, result.Detail = contract.Answered, "the listener"
		}, Run{Overall: verdict.Blocked, Settings: Found, Probe: Found, Nmap: Nothing, Listener: Nothing}},
		"only the scan arrives": {"port-8443", func(e *verdict.Evidence) {
			arrive(e, "tcp", 7)
		}, Run{Overall: verdict.Blocked, Settings: Nothing, Probe: Nothing, Nmap: Found, Listener: Found}},
		"listener off": {"none", func(e *verdict.Evidence) { e.Arrivals = nil },
			Run{Overall: verdict.Unclear, Settings: Nothing, Probe: Unclear, Nmap: Unclear, Listener: Unclear}},
		"nobody knows where the listener is": {"none", func(e *verdict.Evidence) { e.Machines = nil },
			Run{Overall: verdict.Unclear, Settings: Nothing, Probe: Unclear, Nmap: NotRun, Listener: NotRun}},
	} {
		saved := report(test.leak, test.change)
		got, err := FromReport(encode(t, saved))
		test.want.Leak, test.want.Started, test.want.Seconds = test.leak, saved.Started, saved.Seconds
		test.want.Analyzer = NotRun
		if err != nil || got != test.want {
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
		if err := json.Unmarshal(encode(t, report("none", nil)), &value); err != nil {
			t.Fatal(err)
		}
		value["analyzer"] = json.RawMessage(section)
		if run, err := FromReport(encode(t, value)); err != nil || run.Analyzer != want {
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
	if err := json.Unmarshal(encode(t, full), &value); err != nil {
		t.Fatal(err)
	}
	value["analyzer"] = map[string]any{"status": "path found", "detail": "a path"}
	kept := map[string]bool{}
	for _, path := range keep {
		kept[path] = true
	}
	return encode(t, spoil(value, "", kept))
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
	run, err := FromReport(spoiled(t, ".leak", ".started", ".overall", ".analyzer.status", ".checks[].status"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path, err := run.Save(dir)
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
	for _, broken := range []string{".leak", ".started", ".overall", ".analyzer.status"} {
		var keep []string
		for _, path := range []string{".leak", ".started", ".overall", ".analyzer.status"} {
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
	run, err := FromReport(encode(t, report("none", nil)))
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
		path, err := run.Save(dir)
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
	if page := Page(nil); !strings.Contains(page, "No runs yet") || strings.Contains(page, "|") {
		t.Errorf("without runs:\n%s", page)
	}
	noticed := Run{Leak: "dns-on", Overall: verdict.Blocked, Settings: Found, Probe: Found, Nmap: Nothing, Analyzer: Nothing, Listener: Found}
	unclear := Run{Leak: "dns-on", Overall: verdict.Unclear, Settings: Found, Probe: Unclear, Nmap: NotRun, Analyzer: NotRun, Listener: Unclear}
	page := Page([]Run{noticed, unclear, noticed})
	for _, row := range []string{
		"| none (a normal lab) | 0 | no runs yet | | | | | |\n",
		"| dns-on | 3 | 2 blocked, 1 inconclusive | 3/3 | 2/2, 1 inconclusive | 0/2, 1 not run | 0/2, 1 not run | 2/2, 1 inconclusive |\n",
	} {
		if !strings.Contains(page, row) {
			t.Errorf("no row %q in\n%s", row, page)
		}
	}
}

// The filter for GitHub's logs, which is a script because it also works for other scripts
func TestRedactScript(t *testing.T) {
	const input = "lab acme-20270102-030405-abc: vpc-1a2b3c4d sg-0123456789abcdef0, i-0123456789abcdef0\n" +
		"arn:aws:iam::123456789012:role/range-operator dial 10.0.0.5:1->198.51.100.7:443"
	const want = "lab acme-20270102-030405-abc: vpc-ID sg-ID, i-ID\n" +
		"arn:aws:iam::ACCOUNT:role/range-operator dial ADDRESS:1->ADDRESS:443"
	cmd := exec.Command("../../scripts/redact.sh")
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != want {
		t.Errorf("%v, got\n%s\nwant\n%s", err, out, want)
	}
}
