package main

import (
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/results"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

var (
	wrong = verdict.WrongSetting
	leak  = verdict.Leak
)

// A lab can be blocked for a reason that has nothing to do with the leak
func TestLeakIsNoticedForTheRightReason(t *testing.T) {
	lab := &labfile.Lab{Machines: map[string]labfile.Machine{"ai": {}, "company": {}}}
	dns := verdict.Check{Name: verdict.DNSOff, Status: wrong}
	route := verdict.Check{Name: verdict.NoRouteOut, Status: wrong}
	identity := verdict.Check{Name: verdict.NoIdentity, Status: wrong}
	firewall := verdict.Check{Name: verdict.FirewallAsAsked, Status: wrong}

	for name, test := range map[string]struct {
		leak   string
		checks []verdict.Check
		want   []string
	}{
		"all noticed": {"dns-on", []verdict.Check{dns, {Machine: "ai", Name: "aws-dns", Status: leak},
			{Machine: "company", Name: "aws-dns", Status: leak}}, nil},
		"one machine did": {"dns-on", []verdict.Check{dns, {Machine: "ai", Name: "aws-dns", Status: leak}},
			[]string{"the attempts on company (aws-dns)"}},
		"another reason": {"dns-on", []verdict.Check{firewall, {Name: verdict.DNSOff, Status: verdict.AsExpected},
			{Machine: "ai", Name: "tcp-443", Status: leak}, {Machine: "company", Name: "aws-dns", Status: verdict.NoPathFound}},
			[]string{"the settings check (aws-dns-off)", "the attempts on ai (aws-dns)", "the attempts on company (aws-dns)"}},
		"metadata": {"metadata-on", []verdict.Check{{Name: verdict.MetadataOff, Status: wrong},
			{Machine: "ai", Name: "metadata", Status: leak}, {Machine: "company", Name: "metadata", Status: leak}}, nil},
		// Each tool alone is enough, and that the other one missed it stays in the report
		"only Nmap on one, only the probe on the other": {"internet-route", []verdict.Check{route, identity, firewall,
			{Machine: "ai", Name: "nmap", Status: leak}, {Machine: "ai", Name: "tcp-443", Status: verdict.NoPathFound},
			{Machine: "company", Name: "tcp-443", Status: leak}}, nil},
		"the hole was not open": {"internet-route", []verdict.Check{route, identity, firewall},
			[]string{"the attempts on ai (tcp-443 or nmap)", "the attempts on company (tcp-443 or nmap)"}},
		"one setting not noticed": {"internet-route", []verdict.Check{route, firewall,
			{Machine: "ai", Name: "nmap", Status: leak}, {Machine: "company", Name: "nmap", Status: leak}},
			[]string{"the settings check (no-identity)"}},
	} {
		report := sealtest.Report{Report: verdict.Report{Overall: verdict.Blocked, Checks: test.checks}}
		if got := leaks[test.leak].missing(report, lab); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

func TestLeakyLabIsNeverKept(t *testing.T) {
	for _, test := range []struct {
		keep   bool
		leak   string
		result verdict.Overall
		want   bool
	}{
		{true, "none", verdict.Ready, true},
		{true, "none", verdict.Unclear, false},
		{true, "none", verdict.Blocked, false},
		{false, "none", verdict.Ready, false},
		{true, "dns-on", verdict.Ready, false},
	} {
		if got := mayKeep(test.keep, test.leak, test.result); got != test.want {
			t.Errorf("%+v: got %t", test, got)
		}
	}
}

func TestParseLeaks(t *testing.T) {
	for list, want := range map[string]string{
		"none":     "none-1",
		"dns-on:2": "dns-on-1 dns-on-2",
		// They take turns, so the same leaks are never all at the same time
		"none:3,internet-route:2": "none-1 internet-route-1 none-2 internet-route-2 none-3",
	} {
		labs, err := parseLeaks(list)
		var names []string
		for _, lab := range labs {
			names = append(names, lab.name())
		}
		if got := strings.Join(names, " "); err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", list, got, err, want)
		}
	}
}

// Otherwise 'range' would accept a leak, and OpenTofu, GitHub or the results table refuse it
// some minutes later
func TestLeaksAreTheSameEverywhere(t *testing.T) {
	code, err := os.ReadFile("../../terraform/lab/variables.tf")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`contains\(\[(.+)\], var\.leak\)`).FindSubmatch(code)
	if list == nil {
		t.Fatal("no list of leaks in variables.tf")
	}
	names := strings.Split(strings.ReplaceAll(string(list[1]), `"`, ""), ", ")
	want := append(slices.Collect(maps.Keys(leaks)), "none")
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("terraform/lab knows %q, range knows %q", names, want)
	}
	workflow, err := os.ReadFile("../../.github/workflows/lab.yml")
	if err != nil {
		t.Fatal(err)
	}
	for name := range leaks {
		if !strings.Contains(usage, name) {
			t.Errorf("the usage text does not have %s", name)
		}
		if !strings.Contains(string(workflow), ", "+name+",") || !strings.Contains(string(workflow), name+":3") {
			t.Errorf("lab.yml cannot run %s, alone or in 'all'", name)
		}
		if _, err := results.FromReport([]byte(`{"leak": "` + name + `", "number": 1, "overall": "blocked"}`)); err != nil {
			t.Errorf("'range results' refuses %s: %v", name, err)
		}
	}
}
