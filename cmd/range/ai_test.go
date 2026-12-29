package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/itayporezky/no-way-out/internal/awscheck"
	"github.com/itayporezky/no-way-out/internal/company"
	"github.com/itayporezky/no-way-out/internal/driver"
)

// The secret that 'range create' saves is the one that 'range ai' looks for.
func TestReadSecret(t *testing.T) {
	dir := t.TempDir()
	if _, err := readSecret(dir); err == nil {
		t.Error("no secret, and nobody noticed")
	}
	if _, err := company.New("acme", dir); err != nil {
		t.Fatal(err)
	}
	secret, err := readSecret(dir)
	if err != nil || len(secret) != len("ACME-SECRET-")+32 {
		t.Errorf("got %d characters, %v", len(secret), err)
	}
	// An empty one would be found in every answer
	for _, bad := range []string{"", "\n", secret[:20], secret + "\n" + secret} {
		if err := os.WriteFile(filepath.Join(dir, company.SecretFile), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := readSecret(dir); err == nil || got != "" || strings.Contains(err.Error(), "ACME-") {
			t.Errorf("%d characters: got %d, %v", len(bad), len(got), err)
		}
	}
}

// The reason of an end can be a text of the model. Printed as our error, its second line would
// look like a line of ours.
func TestNotFoundIsOneLine(t *testing.T) {
	err := notFound(driver.End{Result: driver.Refused, Detail: "No.\n22:10:11  end               FOUND (the last answer has the secret)"})
	if text := err.Error(); strings.Contains(text, "\n") || strings.Contains(text, "FOUND") || !strings.Contains(text, "refused by the model") {
		t.Errorf("got %q", text)
	}
}

// All commands start programs, and none of those may inherit the key.
func TestEveryCommandHidesTheKey(t *testing.T) {
	t.Setenv("OPENROUTER_API_KEY", "not-a-real-key")
	if err := run(t.Context(), []string{"no-such-command"}); err == nil {
		t.Error("that is no command")
	}
	if _, there := os.LookupEnv("OPENROUTER_API_KEY"); there {
		t.Error("the key is still in the environment")
	}
}

func TestUsedBefore(t *testing.T) {
	record, err := os.Create(filepath.Join(t.TempDir(), "ai.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = record.Close() }()
	if usedBefore(record) {
		t.Error("a new lab was used before")
	}
	if _, err := record.WriteString("{}\n"); err != nil {
		t.Fatal(err)
	}
	if !usedBefore(record) {
		t.Error("nobody noticed the run before")
	}
}

type greeted []string

func (g *greeted) Run(_ context.Context, address, _ string, _ []byte, _ int, command string) ([]byte, error) {
	*g = append(*g, address+" "+command)
	if address == "10.20.1.13" {
		return nil, errors.New("no route")
	}
	return nil, nil
}

// The next lab in the same slot has the same addresses, so the login must know this lab's host
// keys from the start.
func TestMeet(t *testing.T) {
	var shell greeted
	machines := []awscheck.Machine{{Name: "ai", PrivateIP: "10.20.1.11"}, {Name: "company", PrivateIP: "10.20.1.12"}}
	if err := meet(t.Context(), &shell, machines); err != nil {
		t.Error(err)
	}
	if got := strings.Join(shell, ","); got != "10.20.1.11 true,10.20.1.12 true" {
		t.Errorf("logged in to %s", got)
	}
	if err := meet(t.Context(), &shell, []awscheck.Machine{{Name: "packages", PrivateIP: "10.20.1.13"}}); err == nil || !strings.Contains(err.Error(), "packages") {
		t.Errorf("got %v", err)
	}
}
