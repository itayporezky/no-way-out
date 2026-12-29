package main

import (
	"errors"
	"flag"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// None of these may get as far as asking for an AWS login.
func TestBadInput(t *testing.T) {
	for _, line := range []string{
		"", "destroy", "create", "create a.yaml b.yaml", "create a.yaml -expires-in soon",
		"create a.yaml -expires-in -5m",
		"create a.yaml -leak dns-on", "create a.yaml -leak port-8443", "create -leak=none a.yaml",
		"test", "test a.yaml -leak", "test a.yaml -leak none-such", "test a.yaml -leak=",
		"test a.yaml -expires-in -5m", "check-listener now", "delete ../x", "delete UPPER", "delete a b",
		"status now", "audit -save", "audit everything", "nuke no", "nuke yes please",
		"results -check report.json", "results -all",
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

func TestLabID(t *testing.T) {
	longest := newLabID(strings.Repeat("a", 20), time.Now())
	if len(longest) > 40 || !labIDPattern.MatchString(longest) {
		t.Errorf("%q is not a lab ID", longest)
	}
}
