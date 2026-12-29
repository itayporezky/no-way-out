package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// None of these may get as far as asking for an AWS login.
func TestBadInput(t *testing.T) {
	for _, line := range []string{
		"", "destroy", "create", "create a.yaml b.yaml", "create a.yaml -expires-in soon",
		"create a.yaml -expires-in -5m",
		"create a.yaml -leak dns-on", "create a.yaml -leak port-8443", "create -leak=none a.yaml",
		"test", "test a.yaml -leak", "test a.yaml -leak none-such", "test a.yaml -leak=", "test a.yaml -leak dns-on:0",
		"test a.yaml -leak none:x", "test a.yaml -leak none:2,", "test a.yaml -leak none,dns-on,none", "test a.yaml -leak dns-on:-1",
		"test a.yaml -parallel 0", "test a.yaml -parallel 10", "create a.yaml -parallel 2",
		"test a.yaml -expires-in -5m", "check-listener now", "delete ../x", "delete UPPER", "delete a b",
		"imports", "imports ../x", "imports a-1 b-2",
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

// Nine labs start in the same second, and one ID twice would mean one timer for two labs
func TestLabIDsDiffer(t *testing.T) {
	seen, now := map[string]bool{}, time.Now()
	for range 0x1000 {
		seen[newLabID("acme", now)] = true
	}
	if len(seen) != 0x1000 {
		t.Errorf("only %d of %d IDs are different", len(seen), 0x1000)
	}
}

// OpenTofu's last words have 20 lines, and other labs print at the same time
func TestEveryLineSaysWhoseItIs(t *testing.T) {
	now := time.Date(2030, 1, 31, 12, 0, 0, 0, time.UTC)
	want := "12:00:00  dns-on-1          first\n12:00:00  dns-on-1          second\n"
	if got := lines(now, "dns-on-1", "first\nsecond"); got != want {
		t.Errorf("got\n%s", got)
	}
	if got := lines(now, "", "text"); got != "12:00:00  text\n" {
		t.Errorf("got %q", got)
	}
}

func TestLabID(t *testing.T) {
	longest := newLabID(strings.Repeat("a", 20), time.Now())
	if len(longest) > 40 || !labIDPattern.MatchString(longest) {
		t.Errorf("%q is not a lab ID", longest)
	}
}

// A failed login breaks the pipe to ssh, and that happens while every new machine starts.
func TestBrokenPipeIsNotCtrlC(t *testing.T) {
	ctx, stop := catchCtrlC(t.Context())
	defer stop()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = reader.Close()
	if _, err := writer.WriteString("x"); !errors.Is(err, syscall.EPIPE) {
		t.Fatalf("got %v, want a broken pipe", err)
	}
	select {
	case <-ctx.Done():
		t.Error("a broken pipe stops all labs")
	case <-time.After(100 * time.Millisecond):
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
}
