package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
