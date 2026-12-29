package main

import (
	"errors"
	"flag"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// None of these may get as far as asking for an AWS login.
func TestBadInput(t *testing.T) {
	for _, line := range []string{
		"", "destroy", "create", "create a.yaml b.yaml", "create a.yaml -expires-in soon",
		"create a.yaml -expires-in -5m", "create a.yaml -leak dns-on",
		"test", "test a.yaml -leak", "test a.yaml -leak none-such", "test a.yaml -expires-in 1h", "check-listener now", "delete ../x", "delete UPPER", "delete a b",
		"status now", "audit -save", "audit everything", "nuke no", "nuke yes please",
	} {
		var input inputError
		if err := run(t.Context(), strings.Fields(line)); !errors.As(err, &input) {
			t.Errorf("range %s: %v, want bad input", line, err)
		}
	}
}

func TestFlagsAfterTheFile(t *testing.T) {
	for _, line := range []string{"lab.yaml -expires-in 12m", "-expires-in 12m lab.yaml", "lab.yaml -expires-in=12m"} {
		flags := flag.NewFlagSet("create", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		expiresIn := flags.Duration("expires-in", 0, "")
		words, err := parse(flags, strings.Fields(line), 1)
		if err != nil || !slices.Equal(words, []string{"lab.yaml"}) || *expiresIn != 12*time.Minute {
			t.Errorf("%s: %q, %s, %v", line, words, *expiresIn, err)
		}
	}
}

// A lab can be blocked for a reason that has nothing to do with the leak
func TestMissedDNS(t *testing.T) {
	lab := &labfile.Lab{Machines: map[string]labfile.Machine{"ai": {}, "company": {}}}
	setting := verdict.Check{Name: verdict.DNSOff, Status: verdict.WrongSetting}
	ai := verdict.Check{Machine: "ai", Name: "aws-dns", Status: verdict.Leak}
	company := verdict.Check{Machine: "company", Name: "aws-dns", Status: verdict.Leak}
	for name, test := range map[string]struct {
		checks []verdict.Check
		want   []string
	}{
		"all noticed":     {[]verdict.Check{setting, ai, company}, nil},
		"one machine did": {[]verdict.Check{setting, ai}, []string{"the probe on company"}},
		"another wrong setting": {[]verdict.Check{
			{Name: verdict.FirewallAsAsked, Status: verdict.WrongSetting},
			{Name: verdict.DNSOff, Status: verdict.AsExpected},
			{Machine: "ai", Name: "aws-dns", Status: verdict.NoPathFound},
		}, []string{"the settings check", "the probe on ai", "the probe on company"}},
	} {
		report := sealtest.Report{Report: verdict.Report{Overall: verdict.Blocked, Checks: test.checks}}
		if got := missedDNS(report, lab); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

func TestLabID(t *testing.T) {
	longest := newLabID(strings.Repeat("a", 20), time.Now())
	if len(longest) > 40 || !labIDPattern.MatchString(longest) {
		t.Errorf("%q is not a lab ID", longest)
	}
}
